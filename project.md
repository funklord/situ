# Situ

A schema language and compiler for byte-exact data layouts, in which
*capability properties* -- in-place mutability, addressability, canonical
encoding, authentication coverage -- are first-class, statically inferred,
assertable, and reported back to the schema author as actionable design
feedback.

Artifacts:

| Thing               | Name        |
|---------------------|-------------|
| Schema file         | `*.situ`    |
| Compiler            | `situc`     |
| C runtime (minimal) | `libsitu`   |
| Capability map file | `*.situ.map` |
| Wire signature file | `*.situ.wire` |

---

## 0. How to use this document

This is a design specification, not a tutorial and not a finished grammar. It
is the authoritative source of intent, and it is kept current: when the
implementation learns something the specification does not say, the
specification gains it.

Rules for the implementer:

1. **Section 11 (the capability lattice) is the core of the project.** Every
   other part of the compiler exists to feed it or to report its results. If
   a design decision elsewhere conflicts with keeping the lattice sound and
   decidable, the lattice wins.
2. **Do not implement ahead of the phase plan in Section 26.** Each phase has
   acceptance criteria. A phase is done when its criteria pass, not when the
   code looks complete.
3. **Syntax in this document is a v0 proposal.** Where a construct's surface
   syntax is marked OPEN, choose something consistent with the rest and record
   the decision in `doc/decision/`. Do not silently invent semantics.
4. **When something in this document is ambiguous or contradictory, stop and
   ask.** Do not resolve ambiguity by guessing; a wrong guess about capability
   propagation is expensive to unwind later.
5. Everything in `doc/decision/` is append-only. One file per decision,
   numbered, with the alternatives considered.

   **Two numbering schemes live there, and the second is deliberate.** A
   DECISION is `NNNN-slug.md` in one sequence, 0001 upward. A FINDING
   moved out of section 26 keeps its own number: `26.NNN-slug.md`. Set by
   the copyright holder 2026-10-17, and the reason is the citations --
   section 26 is cited about 4,000 times, **2,652 of them from source**,
   `codegen/c/emit.py` alone citing 109. Renumbering into the `NNNN`
   sequence would invalidate every one of those sites, in code comments
   nobody would think to grep.

   `harmonization.md`'s settled inventory spells a record `NNNN-slug.md`,
   so this diverges from it, with the measurement above as the technical
   reason. Signalled to `claude-guidelines`' signal list rather than left
   as one tree's habit, because the next tree to move findings into
   records meets the same question.

   **The append-only rule above is the DECISION's, and findings are
   exempt.** Set by the copyright holder 2026-10-17. A decision is a
   position taken, so amending one rewrites history somebody may have
   relied on and a later record supersedes it instead. A finding is a
   running record of what the code does: it gets struck through when it
   is overtaken and amended when it is wrong, which is how section 26
   was written and is why these moved at all.

   **The `Status:` line says which rule applies**, so a reader need not
   remember this paragraph: a finding reads `Status: recorded` and a
   decision `Status: accepted`. Held by
   `test_a_record_says_which_rule_governs_it`, because a distinction
   between two kinds of file that lives only in prose is one that drifts
   -- 512 and 62 today.
6. **Where this document can be checked against the code, it is.** Five things
   here are held to the implementation by a test that fails when they drift:

   | Section | Checked by |
   |---|---|
   | 7, via `doc/grammar.ebnf` | `test_grammar_sync` |
   | 11.3, the propagation table | `test_the_spec_table_matches_the_rows` |
   | 21, the CLI surface | `test_the_cli_section_lists_every_command` |
   | 23, the repository layout | `test_the_layout_section_lists_every_compiler_module` |
   | 20.2, the failure classes | `test_the_failure_classes_match_the_runtimes` |

   Two of 26.31's claims are checked now as well --
   `test_no_construct_falls_through`, that no construct in this repository
   reaches a backend's fallthrough note, and
   `test_backends_refuse_the_same_members`, that what one backend declines the
   other three decline too. Both read generated output rather than running it,
   which invariant 22 is the standing warning about: they hold classification
   and agreement, never behaviour. Every construct they cover was separately
   run against real bytes in each backend.

   The rest of 26.31 is still a survey, and a reader picking this up should
   re-derive it from the generated output rather than trust it to have aged
   well. It has been materially wrong four times. A list that cannot be
   checked should say so.

   Every one of them was added *after* finding the drift, and every one found
   more of it than expected: 11.3 was about twenty rows behind, 21 named a
   `--strict` that never existed and called three per-subcommand flags global,
   23 was missing a module, and 20.2 listed five of the seven failure classes
   -- and the check that found that also found two runtimes short of one.
   Prefer adding a check to adding a promise -- a normative table nobody
   verifies is a comment, and a list a reader types from is worse than that.
7. **Read 0 through 25 and 27 through 28; look 26 up.** The log is around
   six sevenths of this file and the whole of it is past what one reader
   holds at once. So an instruction to "read project.md" is not one
   instruction: the specification is read through, and the log is reached by
   number, which is what the cross-references are for, or by `grep`.

   **No count of this document appears in this rule, and that is the
   remedy rather than an omission.** A present-tense count of the tree's
   own shape is falsified by the commit that records it -- the first
   version of this rule quoted four, and every one was wrong before the
   day was out. The proportion is stable and the figures are not, so what
   is kept here is the method:

       wc -lc project.md                 the whole
       grep -n '^## 2[6-7]\. '           where the log starts and ends
       awk 'NR>=a && NR<=z' | wc -lc     the log, between those two

   Where the reader counts tokens rather than bytes, derive the ratio
   rather than quoting one: divide a range's byte count by the token count
   that reader reports for the same range. Measured that way on
   2026-09-24 it fell between 2.765 and 3.053 bytes per token over four
   disjoint ranges, which put the file near 700,000 -- readable once, by
   a reader carrying nothing else. That ratio belongs to whichever reader
   is asking and is re-derived, never quoted forward.

   26.100 and 26.113 are the same rule met from the other end: each exists so
   that a reader need not walk a run of phase entries to find what they
   settled. That is the shape to add to when the next run has a rule in it.

---


## 0a. Where the work stands

**Read this first; section 26 has the history.** Updated 2026-11-20 at the
end of /go run 7. Run 6 ended at `4b766d8b` with every batch through the
full gate and both live consumers (openmlx4's `schema_check`, fuzznet's
`map --check`/`wire --check`) passing against it.

**Run 26 (2026-11-26):** a run of varints has `_next` too (26.1173), on
the holder's word after a census found none in any consumer but the
shape everywhere in SQLite, protobuf, wasm, DWARF and QUIC. It keeps the
next element's start, so no element is read twice, and a frame-sized run
drops its count, whose walk is the one being resumed.

**Run 28 (2026-11-26):** example/elf added (26.1177): the header-names-
its-tables shape, which found the builders ignoring an argument's count.
Performance, on the holder's word that it is
live work where a structure has settled. A recursive struct's nesting is
probed once at the top of its cycle (26.1175): nested JSON validated 3x
faster in C, 5.5x in C++ (which also probed twice per level), 2.9x in
Rust. Validation was still O(n * depth) in what it measured, until runs
33-34 (2026-11-30): one pass in all four backends (26.1196-26.1200),
nested JSON 0.71 to 24.9 MB/s in C, and `--no-one-pass` for a build that
would rather have the code size (26.1201).

**Run 37 (2026-12-01):** the C check is one pass for a struct nothing
recurses through too (26.1206): a struct holding runs of structs, or a
member behind one, measures each member once. A DNS message checked in
21 times fewer instructions, a gzip member in up to 21 times fewer,
bitcoin's transaction 3.3, HTTP's heads 1.7, a radiotap header 9 to 12
(26.1207); no corpus vector costs more.
Python (26.1208), C++ (26.1209) and Rust (26.1210) followed, each
with its rule for when it gains measured.
Python's then walked a run of leaves three times and a run of the
set's structs twice; once each now (26.1212), the DNS message 2.9
times faster again.
A leaf holds the offsets its walk found (26.1213): radiotap 6 to 10.6
times faster in Python, QUIC's initial packet 6.7, TLS's records 2.5.
And `validate` asks for the arm that is present rather than catching
four refusals (26.1214): the corpus's median vector 1.37 times faster.
C, C++ and Rust ask the same way (26.1215), and C's checks hold what
they measure: JSON values up to 1.8 times fewer instructions in C and Rust.
Two quadratic walks went the same day (26.1217, 26.1218): a run the frame
ends asked its own count, a walk, per element, and a run counted from behind
another re-walked that one per element -- up to 210 times the instructions.

**Run 35 (2026-12-01):** `example/json` accepted `{"a";1}` -- its colon and
separators were bare bytes, and six readers agreed. Held to `json.loads`
now (26.1202), and smtp's reply separator closed the same way (26.1204);
the change found a packer crash, a C++ overread and a lost one-pass check
on the way, and `wire --check` stopped calling a closed enum BREAKING
(26.1203). Its one exception, a leading zero, closed on the
holder's word: `[leading_zeros = refused]` on a scaled number (26.1205).

Also run 26: `required` refuses a message nested past its bound (26.1174),
fuzznet's 100000 `[` having overflowed the stack framing it; CONSTRAINT
past `[depth]`, DEPTH past a smaller `[limit]`, as `validate` refuses, and
handed up through every level rather than read as short.

**Run 22 (2026-11-26):** every walked run of structs has a `_next`
cursor in the four backends (26.1172), on the holder's word, for fuzznet
and raidcfgd's hand-written walks. Derived from each backend's own walking
accessor, so the two cannot disagree; pinned per corpus schema.

**Run 21 (2026-11-26):** wire signature v4 labels a nested variant by its
path and types its arms (19.3); every committed `.situ.wire` moves to v4.
fuzznet and openmlx4 were told before the push (their inboxes) to
regenerate: their `--check` reads format-only, 0 breaking, 0 compatible.

**Run 20 (2026-11-26):** `example/json` frames `[]` and `{}`. fuzznet's
inbox (20261126T0642Z, its sec 1459) found AcoustID's `"results": []`
refused: a `while` run is never empty (8.6), so `{}` was a member short of
its five bytes. Fixed in the schema as 8.6 prescribes -- the byte after the
brace is peeked, whitespace and all, and a closing one selects an empty arm;
the run moved into `members`/`elements`, one more struct per nesting level
(`[depth = 64]` is sixteen levels now). No language change.
Closed beside it: `required` over a peeked discriminant behind a lead
(`peek u8 kind skip;`) answered whole for an empty or all-whitespace
buffer, the byte read as zero and `default: error` choosing nothing. The
four backends and the Python walker's `frame_min` now guard the byte's
arrival at the cursor (`traverse.peeked_at_the_cursor`), answering
`max(at, pos + width)` -- never above the truth, since an overstated need
stalls a framer for good. The walker takes the same larger of the two,
so the five readers agree with a fixed member after the variant as well.
Five corpus structs take the guard: json's three, sexpr's, matroska's.

**Runs 17-19 (2026-11-24), rules over lists, folded at 96% of the week:**
pushed through `2bf095c6`, gate g60 green, openmlx4 and fuzznet's 66
specs passing.

- Rules over a run's elements (26.1170): `any`, `all`, `count`, `unique`
  in a `when`, in the four backends, both walkers (image section 36,
  opcode `RULE`) and the dissector (a second walk of the run, tallies
  read behind `~= nil`). Asked against fifteen contexts across six
  readers; faults found and fixed: C++ read the enclosing struct, a run
  at a static offset or of fixed-size elements did not compile in
  C++/Rust/Python, the C walker declined a bit-field key.
- `count(key)` of a run of bytes is its content without a terminator
  (26.1171), for fuzznet's 64-digit host key and 1-32 names; all seven
  readers. `unique` over a delimited key compares content in both
  walkers.
- Framing a `while` run spun forever in all four backends on an element
  of zero bytes (`429241a0`); `fourway.answers` bounds a driver at 120 s.
- `wire --check` reads a composite key as one fact; the Lua test stub has
  `TvbRange:raw()`, so 26.1128's byte-run comparison runs under it.
- Chunk interleave is out of scope until a stream needs it (fuzznet).
- Next, nothing above the bar without input: a token compared inside a
  rule and rules over `until` runs wait for fuzznet to name a format;
  the inbox items below are done.

**Run 12 (2026-11-22), the walkers held to the backends by fuzzing:**

- The fuzz corpora replayed through the Python walker against C's differ
  (the four-way replay never asked the walkers): bitcoin's padded
  `minimal` varint (26.1134), CBOR's lone `d9` -- all four backends called
  one byte "too deep" through a cut-short varint (26.1135) -- a static pad
  checked one byte of three, and a pad of none read the next member, in
  all four (26.1139), and in the walkers `[trim]` on a text number, a BCD
  nibble above nine, a tag's span asking a member outside it, and validate
  state shared between threads with an `or OK` reading "cannot say" as a
  pass (26.1136-26.1138, 26.1140). A second pass: every schema agrees.
- A differential fuzzed over the walker itself, kept as `make
  fuzz-walker-differ`: three more walker bounds and one accepted count
  (26.1142). The corpora through the C walker's verdict against the
  Python walker's: one more, an indexed region validated as one element
  (26.1143).
- The editor: a run grows inside a window opened from its parent, and the
  CLI and the Qt window carry the chain (`--within`, 26.1141); a `[holds]`
  run opens as its struct, so two lengths move at once; and every frontend
  opens a run's elements one by one (26.1144) -- a PNG `tEXt` chunk edited
  in a whole file.
- Run 13: a window over part of the file follows a resize made in another
  rather than refusing (26.1146).
- Run 13: `--insert NAME:N=HEX` and `--remove NAME:N` put an element into a
  run of structs or take one out -- a PNG chunk -- its count and its new
  tags following (26.1147).
- Run 13: the C walker's own fuzz corpora, never kept before, replayed
  against the Python walker: a `u64` past INT64_MAX read negative in
  lengths and bounds (26.1148), and a variant read as a number (26.1149).

**Run 9 (2026-11-21), from fuzznet's inbox:**

- 20261120T2130Z, its review of 26.1122 (its sec 1325): behind the gate by
  the region's name; `head.msg` from the gated view (fuzznet's head is the
  AEAD's associated data, so as verified as the interior); a received
  request is a second relation, not a flag; a caller-assigned `uint32_t
  peer` is enough provided the peer is the VERIFYING CONTEXT (fuzznet's
  `fzn_caller_t` session), not the network peer -- message numbers are per
  session and two sessions can talk to one peer. Reuse of a handle is safe
  once nothing can verify under the old session's key. No per-peer
  `submit`. Built in all four backends (26.1122's last section): match,
  peek and the driver's `on_message` take the gate; `_from` calls carry
  the peer; the event-loop drivers gained a `verify` hook.
- 20261120T2230Z (its sec 1327): a trailing member present when the bytes
  allow -- its setting record gained `rank` (u8) before `signature[64]`,
  and journals hold records one byte shorter. Asks for `[optional]` by the
  frame's length, a builder taking it or not, a view saying whether it is
  there. Built as `variant tail switch (remaining)` (26.1125): a case per
  shape, each held to its length; NTP's authenticator is the corpus's.
- 20261120T2330Z (its sec 1330): all 48 of fuzznet's settings declared as
  a registry and held to its hand table by test, every row agreeing. Gap:
  a delimited run states no least length -- `u8 host[] until " "` lets
  the host be empty; asks for `until ... min N` or `[min_size]`. Its
  `[minimal]` versus leading zeros difference is its own, kept open there.
  Answered without new syntax: a `when` rule says it already, `when
  size(address.host) < 2 refuse empty_host "..."` -- the span counts the
  delimiter -- and C and Python refuse " 2947" and accept "h 2947" with it.
  A floor on the scan would be a second way to state one rule.
- 20261121T0130Z (its sec 1335): the C builder counted two counted struct
  runs into one `situ_count`, so `hop_count` was written as entries plus
  hops and the builder's own validate refused it. Fixed, with the count
  refused past what its field holds, as Python and Rust did
  (`test/unit/test_a_builder_counts_each_run_apart.py`). Also met: no
  builder for a struct whose tag names no codec, as designed.
- 20261121T0400Z (its secs 1338, 1339): the counter fix moved its routing
  manifest and every counted-run builder onto generated code. Two more:
  (1) OPEN -- an import re-emits the imported unit's code. Its contact
  request imports the contact card for `[holds = fzn_contact_card]`, and
  under the importer's prefix the unit carries the card's whole checker
  again (4412 bytes of text beside the card's own 4420, a 5500-line
  header); about 30 layouts remain, several importing the contact device.
  Wanted: an importing unit that calls the imported unit's generated
  functions, its prefix named at the import, instead of emitting them.
  Built as `build --linked FILE=PREFIX` (section 21): its request unit's
  text 4412 -> 482 bytes, both accepting its own vector alike. Found
  beside it, in the plain build too: `_edit.h` declared `card_len` twice
  for `u8 card_len; u8 card[card_len]` -- fixed, the run's length is
  `<run>_span` where `<run>_len` is a member. The lens it suggested, members
  named like the suffixes situ derives (`x_len`, `x_ptr`, `x_span`, `x_view`
  beside a run `x`), found one more in C: a builder counting a run of FIXED
  structs (`u8 n; inner y[n]`) never declared its counter. Python refuses
  `x_offset` beside `x`, and C++ and Rust fail to compile it, which 0062
  records as their way of refusing; the rest compile in all four.
  (2) A gained `holds` was reported BREAKING, "a peer misreads"; it is a
  tightening and now says so (26.1118 amended).

- 20261121T0600Z (its sec 1341), adopting 26.1122: (1) NEEDED -- a
  track by the key's values, without a request view: its asks table also
  awaits exchanges whose request somebody else sealed and sent (a relay's
  forwarded question), holding only `msg` and its own sender, and
  `_track_by_id_with` holds no key so the driver never matches them.
  Built in all four: C `<table>_key(...)`, `_record_key_from`,
  `_track_key_from`; the others' spellings in 26.1122's last section. (2) A
  reply in pieces: it peeks per piece and matches only the completing one
  -- its own. (3) The gate points into the receive buffer; a line in
  `_on_message_from`'s comment should say its bytes must live until the
  call returns.
- 20261121T0700Z (its sec 1342): the setting reads through `switch
  (remaining)`, every malformed shape probed refused. (1) No builder for a
  struct ending in that variant, and no "no builder for X" line saying why
  -- `ntp_datagram` has none either. (2) `wire --check` calls moving the
  last two members into the 65-byte arm BREAKING ("everything after them
  shifts"); a ranked setting's bytes are identical. (3) The enum/field
  macro-collision warning saved it a quiet collision. Answered: (1) the
  builders exist, one per arm, `<struct>_build_<arm>` -- it found the arm
  structs' own `<arm struct>_build` and took them for those; their comment
  now says a length-selected arm writes no discriminant. (2) Fixed: members
  that one `case` arm reproduces at the variant's offset compare as that
  arm, and the change reads backward-compatible.
- 20261121T0800Z (its sec 1344): OPEN, performance. Its signed record
  opened through the generated view and `check` costs 21-24 ns against
  7.5 ns by hand at -Os (20.8 against 5.9 at -O2), 20 million opens: 49%
  in the caller (inline `_view`, `_signature_offset`), 36% in `_check`.
  Its guess: offsets recomputed per field with bounds folding on every
  step, `check` and the accessors each re-deriving the variable member's
  position. Accepted there (a verify follows every open); the number that
  matters on a store scan or a router. Measured here on its schema, 20
  million opens of view + `check` + `_signature_offset`: 17.9 ns against
  8.9 by hand at -Os, but with `-flto` and NO change to the generated code
  3.4 against 9.0 (2.3 against 7.7 at -O2) -- faster than the hand version.
  With `situ_view_at` and `check` copied inline into the caller, the same.
  So the gap is two calls across units and a 32-byte view passed by value
  into `check`, not the offset arithmetic: the generated checks fold to
  fewer instructions than the hand ones once the compiler sees them. The
  answer for a store scan is LTO (or inlining `check`), not a new shape;
  left at that, since an always-inline `check` trades the size the
  build rules ask for.
- From fuzznet (inbox 20261122T1804Z): six gaps before its
  `chunk/reassembly.c` can move onto 26.1123's table -- a per-sender slot
  cap, forget by key, an add from parts already opened, a per-piece
  deadline, bounds at init, a 64-bit clock. `forget`, the per-sender cap
  (`per`, `per_max`), a piece's own deadline (`expires`), an add from
  opened parts (`_add_parts`) and bounds at init (C's `_init_in`, in the
  caller's memory) are built in all four, and the clock needs nothing --
  all six answered, in 26.1123's record with fuzznet's spelling. Nothing
  is open here: fuzznet moves `chunk/reassembly.c` onto the table next,
  and what it meets doing so comes back as a new message.
- fuzznet's network list, where it stands: (1) reassembly, (2) matching
  after the tag and (3) the replay window are built in all four backends;
  (4) erasure coding it declined; (5) many peers is 26.1122's `peer`. (6)
  a relayed exchange, reviewed by fuzznet (20261121T1300Z) and built in
  all four (26.1126): one exchange id awaited under a second (peer, key),
  every key ending with it. Friction (b), a builder taking an arm's fields, was
  answered by 26.1121's in-place build and is not built.
- Found by fuzzing, after the reassembly work (2026-11-21): the C fuzz
  harness walked a counted run to its CLAIMED count, so a CBOR map
  claiming 2^32 pairs hung `make test-c`'s smoke step for 30 minutes on
  one random draw (fixed 4672cfec: stop at the first unreachable index).
  With that gone, libFuzzer found two faults in the generated readers,
  both on master: an extent guarded only by its constant prefix read a
  peeked discriminant past the buffer (C and C++; 2 bytes, `A1 00`, read
  a third), and the nesting probe went on after a "too deep" answer,
  exponential in nesting (all four; 40 maps a second in C, 159 s in
  Python). Fixed in 87bba626, the probe returning at the first too-deep
  answer; the over-read finally in 33f63fdc, which reads a missing peek
  as zero, as Rust and Python do -- guarding the whole extent with 0
  (gate 13) and then with the struct's floor (gate 14) each split the
  readers on a zero-byte view.
- Run 10 (2026-11-21), libFuzzer over the 45 schemas the 8-schema sweep
  had not reached, 90 s each: 44 clean, and CBOR timed out again. At the
  depth cap an extent answered 0, so a pair whose key was capped measured
  its value at the key's own offset, two descents a level for sixteen
  CBOR levels, paid again by every probe, count and `_at` from depth zero
  -- 1.6 KB of `bf` took 6.9 s in C, 5.3 s in C++, 70 bytes 20 s in
  Python. The cap answers the rest of the view now (26.1127), one line per
  backend; a message one turn too deep refuses as too deep rather than
  BOUNDS, and C's and C++'s nesting probe gained the fixed-prefix guard the
  change made reachable. `make fuzz-cpp` had not linked since a
  checksum's kernels moved to the derived unit (efee14c3); its first full
  run, 62 C++ harnesses at 30 s, was clean. On the fix: CBOR 600 s
  clean; the Python harness over every C corpus (45 schemas) raised
  nothing but `SituError` and nothing took over a second; a C-against-C++
  libFuzzer differential -- both `differ` drivers in one binary, aborting
  on any difference in their text -- 52 schemas at 60 s, no disagreement,
  so it was not made a target. Its one trap: the C driver is a `main` that
  never frees, so LeakSanitizer must be off (`ASAN_OPTIONS`, not only
  `-detect_leaks=0`).
- 20261121T1530Z: fuzznet matches a reply only once it has verified and
  REASSEMBLED it, when the frame it came in is gone and it holds the key's
  values and the verifying session. Built in all four, the twin of
  `_track_key_from`: C `<table>_match_key_from` and `<drive>_on_key_from`,
  Python `take_key` and `on_key`, Rust and C++ `take_key_from` and
  `on_key_from`; `_match_from` and `_on_message_from` are now those after
  reading the key (26.1122's last section).
- 20261121T1640Z: `==` between two byte runs in a `when` wrote C that did
  not compile -- 26.1128.
- 20261121T1820Z: `--linked` lost the builder for a struct nesting a
  linked one by extent -- 26.1130.
- 20261121T2000Z: `wire --check` called four of fuzznet's contracts
  breaking where no byte moved, its roster bundle fourteen times --
  26.1129.

- 20261121T1000Z: fuzznet answered 26.1123's three review points (its
  record's last section): a stride, not a total, set by the first non-last
  piece, a last piece arriving first held until one does; no erasure on
  the table; `missing` as capped `(first, count)` ranges. It adopts
  `_track_key_from` and the setting's per-arm builders. Built for C:
  `reassemble NAME(p: T) by REL [...]` and `<stem>_reassemble.h` (26.1123's
  last section); the key ceiling moved 32 -> 64 for its 38-byte key. All
  four backends write the table.

**Run 8 (2026-11-20), the editor's frontends as the siblings' (26.1113)**
-- the holder asked for the GUI/TUI "like the other projects", a TUI
without huge dependencies kept, and the pertinent code shared:

- `editor/view.py` decides every cell; the text table, the curses TUI and
  the window (through the JSON's `view`) all draw it. `situ-edit --put`
  is the one typed-value rule both interactive frontends send.
- `situ-edit-gui` (renamed from `-qt`), qmake, `qtty` submodule at the
  root (moved from `vendor/qtty` 2026-11-23, as harmonization.md settled):
  `--tui` is the same window on a terminal; `make gui-example` opens it on
  NTP's server reply. `situ-edit-tui` stays curses, needing only Python.
  `--grab FILE` saves the window as a PNG and exits; `make screenshots`
  uses it headless for the README's picture of a TCP SYN, beside
  `situc advise` on TCP rendered as SVG (`tool/screenshot.py`,
  `doc/screenshot/`, harmonization's "Show it", 2026-11-26).
- The holder's earlier question -- vendor qtty for the window? -- is
  settled by that request: yes, beside the curses TUI, not instead of it.
- Later in the run, for fuzznet: replay windows (26.1120) in all four
  backends -- the counter form adopted there; the nonce table the
  caller's, `expiry = caller` -- and designs for its items 1 and 2 put to
  it for review before code: reply matching after the tag (26.1122) and
  datagram reassembly (26.1123). Also the shifting write, member-by-member
  display, checksums over an image (26.1115-7; part C of 26.1117 not
  needed, by openmlx4's measurement), the wire check through `[holds]`, capped remaining runs
  and in-place builders (26.1118-21).
- File identification (26.1124), the holder's shape: `identify` in the
  format's schema, `situc identify` judging files in named levels, and
  `--magic`, `--mime` and `--c` from the same declaration, each held to
  its real consumer (file(1), gio) or to the other matcher.
- From fuzznet (inbox 20261120T1231Z, against add80c9a; its sec 1311): the
  holder wants fuzznet on situ as fully as possible, losing no function or
  performance. ~3500 hand-written lines remain on its wire path. What would
  let it drop code, most first: (1) a datagram reassembly rung keyed by a
  relation, bounds in the schema, able to name missing pieces; (2)
  matching a reply on a verified view, after a `verify_gated` region
  opens, with a key naming verified fields; (3) a replay window per
  sender, its size in the schema; (4) erasure coding as a codec over a
  message's pieces; (5) one driver over many peers and sockets, the peer
  part of the key; (6) a relayed exchange (inner and outer ids, resent
  together). Sessions and key agreement it keeps. Frictions: (a) an
  output-stem option on `build` (generated `heard.c` meets a hand-written
  one); (b) one call building a message with an arm's fields instead of
  row-then-message; (c) an `embed`/opaque tail naming its schema; (d) the
  runtime banner still names c24fe412. Not yet taken up, except: (a) is
  not built -- the stem names the files and the "generated from X.situ"
  line in some twenty generators, so a correct option threads the schema's
  name through all of them, and fuzznet renamed its schemas instead (its
  sec 1313); (d) is fuzznet's own vendoring line in
  `wire/generated/situ.{c,h}`, not situ's, so it moves when fuzznet next
  copies the runtime.
- From fuzznet (inbox 20261120T2010Z): `wire --check` misreported
  widths after a `[holds]` run sized by a field -- 26.1118's splice lined
  the held struct's members up against the fields after the run. Fixed:
  only a run that is exactly the struct is expanded (26.1118). A gained
  `holds` is a tightening, backward-compatible only (20261121T0400Z
  overturned 20261120T2050Z's "breaking"). The nonce
  set there waits on fuzznet's holder choosing the clock's unit.
- From fuzznet (inbox 20261120T1930Z), answering the zero-expiry
  question: neither `replay` over an arm nor a rule keyed on a field fits,
  since its frame kind is a sealed value whose meaning is the consumer's;
  the rule comes from the consumer at run time. Built as `expiry =
  caller` (26.1120), the calls taking `expiry_required`. fuzznet
  regenerates at b4f405c9 for the nonce table and the guard.
- From fuzznet adopting replay windows (inbox 20261120T1900Z; its sec
  1320): the counter window is adopted -- `replay heard(h: ...) [counter =
  h.counter, window = 64]`, `heard_check` before the AEAD open and
  `heard_record` after, 29 hand lines gone, its suite and fuzzing
  unchanged. Met: (1) its public session struct holds the window and
  builds `heard_t` from its own fields, so `top`/`seen`/`any` want saying
  stable; (2) the nonce form's `capacity` is the consumer's, not the
  schema's -- a phone and a relay differ by orders -- so the table and its
  length want handing over, the schema stating the sizing rule; (3) a
  zero-expiry rule per frame kind (a command must state one, a grant may
  not), i.e. `replay` over an arm or a rule keyed on a field; (4) the
  replay header's guard doubles the stem, and `--layer converse` also
  writes `_frame.h`. The nonce set stays hand-written there until (2) and
  (3) have a shape.
- From fuzznet adopting `[holds]` (inbox 20261120T1400Z): (1) `situc wire
  --check` reads a byte-identical change as BREAKING -- fourteen fields
  replaced by a run that `holds` a struct of exactly those fields, or an
  imported struct replacing an identical local one; the check compares
  field lists and should see through `holds` to the bytes -- done, 26.1118.
  (2) No builder -- done, 26.1119
  for a struct ending in a `[remaining]` run even with `max`: a builder
  taking the run as bytes and a length, as a nested member is, would do.
  Minor: dropping `max` from such a run widened the message's bound to
  unbounded, said only as one line among the breaking ones.
- fuzznet's permit grammars (inbox 20261123T1606Z, answered as its
  inbox 20261123T1720Z with a probe schema): the local and events permits
  are describable today -- a token set of the five rights spellings, a
  peeked variant for `#id` and `@group`, a `[chars]` name, `whitespace`
  for runs of spaces -- and the remote one is too except "`none` stands
  alone", a rule over a run's elements that situ has no quantifier for.
  Rules over lists: wanted (holder, 2026-11-24). fuzznet's cases, by its
  own ranking: its manifest's pairs strictly ascending by a key of two
  members (`chain/manifest.c`, data from the wire); the remote permit's
  "none stands alone"; the group list's "no name twice" (its message,
  2026-11-24). Built in that order: a composite `[ascending]` key, then
  quantifiers over a run's elements in `when`.
- From fuzznet, relaying netcfgd (inbox 20261124T0245Z, fuzznet sec
  1428): moving fuzznet's layouts onto situ's generated C grew netcfgd's
  installed binary by 158,528 bytes (text +121,656) at -Os with section
  GC -- spread across generated modules (fzn_entry_record +6.7 KB,
  fzn_contact_devices +6.3 KB, a tail of `_check`/`_pack` near 1 KB each).
  Not a request; both offer to rebuild at a named situ commit. Measured
  here over fuzznet's schemas (edit layer, -Os, section GC, the .c files
  alone): a length behind a dynamic offset re-emitted its driver's getter
  inline; calling it cut `fzn_entry_record` 5,973 -> 5,502 bytes and the
  set 197,267 -> 194,215 (1.5%). Two tried and dropped: a shared `[chars]`
  helper (larger than the inlined loop, 5,973 -> 6,018). Most of the
  consumer's growth is likely the header's `static inline` accessors
  compiled into each caller, which this .c measurement cannot see; the
  next step is fuzznet's own build at a named situ commit. Measured by
  fuzznet at e485b900 (its ca97214f): embedded profile text 1,041,027 ->
  1,039,563 (-0.14%), so the headers' inline accessors are where to look
  next; across the whole span its text grew 37,496 bytes (3.7%) and its
  bss shrank 593,984 (inbox 20261124T0403Z). Same message: fuzznet kept
  its own nonce set over the replay form, for admission order (its sec
  1430); and `ahead = 2^64-1` printed the `ahead = 0` note, read as a
  wrap -- the note is for zero alone now.
- Done 2026-11-23, run 16: this run's constructs (spelling rules, time,
  `while ... | end`, typed tlv values) put into `edges.situ` and asked
  against seven contexts each. The four backends agreed in every cell;
  C++ emitted a tlv's known struct after the class validating it
  (bcb52caf). The walkers answered OK for a typed region one struct down
  or in an arm (b4cdda5f), the Python walker framed an arm's struct by the
  parent's frame (97007385), and the simple tlv form -- `tag_type`,
  `length_type`, every region openmlx4 writes -- was not in the image at
  all, so no walker measured one; it is packed as one `prefixed` rule now.
  Then the walkers hold a tlv region's order, its known tags and its
  once-only tags (26.738, 26.740, 26.741), where both declined them: the
  image carries an identity program and an `image_tlv_known` row per tag.
  And a typed value (26.1167): each element of a struct-typed value runs
  that struct's own validate. Still declined: a region keyed on a running
  part (CoAP's `previous + delta`), which no program over one tag computes.
  On the way, a region one struct down measured 0 bytes in both walkers,
  its items never walked (083467ce).
- Done 2026-11-23: a delimited token member in a variant arm did not
  compile in C and was unchecked in C++ (fuzznet inbox 20261123T1616Z).
- Done 2026-11-23: situ-edit-gui's dark-desktop detection, a copy of
  snurra's in `gui/desktop_scheme`, is qtkit's now (`qtkit/` at the root,
  `qtkit_follow_desktop` with `SITU_THEME` as its override; claude-
  guidelines inbox 20261123T1226Z). It also follows a change of desktop
  scheme while running, which the copy did not.
- One copy of each dependency, at the leaf (claude-guidelines
  harmonization.md f26d139; situ is step 3 of 8, from snurra's inbox
  20261124T0341Z): situ keeps its `qtty/` and `qtkit/` submodules, and
  `make gui` takes each from outside -- a consumer building situ's window
  beside its own copies sets `QTTY_DIR=` and `QTKIT_DIR=`. A directory
  given is never fetched into; one holding no `qtty.pri`/`qtkit.pri`
  stops the build naming the variable. qmake gets both, through a stamp
  that reruns it when either changes. Neither has submodules of its own,
  so nothing situ builds vendors them again. Proved in a fresh clone:
  built from copies outside it with its own two directories unfetched, a
  second make wrote no file, `QTKIT_DIR=/nowhere` stopped by name, and a
  changed `QTKIT_DIR` reran qmake and recompiled.
- File identification: the first tier is built (26.1124) -- `identify`,
  `situc identify`, `--magic`, `--mime` (shared-mime-info), `--c` (the
  one-pass matcher), and the named text heuristics `utf8`, `ascii`, `csv`,
  `json`. Left: the deeper tiers (a walk, a container member), built when
  a format needs one. The
  holder's shape, as given (2026-11-20; LOW PRIORITY, other work
  first): an identification declaration INSIDE the schema of a `target
  file` format, made of evidence items that name the format's own members,
  preambles and enums rather than restating its layout; each item
  sufficient, required or supporting, and an extension either a hint or
  proof within a weak routine -- the format and how it is detected are not
  assumed to be one thing. Confidence in named LEVELS (certain, likely,
  possible), not a score: "numeric classification rarely works for
  cooperative ventures". Weak text formats (CSV, JSON, INI) are in scope,
  through named built-in heuristics rather than a language to write them
  in. The compiler costs each item so a search tool can run the cheap tier
  across every format in one pass; magic(5) and shared-mime-info exports
  from the same declaration.
- The shifting write's first slice (26.1115): a byte run takes a new
  length, the scalar sizing it follows, a covered CRC is recomputed. A
  window inside a larger message and two fields at once followed
  (26.1141), and a run of structs gaining or losing an element (26.1147).
- From claude-guidelines (inbox 20261120T1219Z, against add80c9a): the
  window lacks what every GUI here carries (harmonization.md *GUI: Qt
  Widgets*, c921a5c): a copyright line in `--version` and an About window
  in a Help menu, a dark palette on a dark desktop, a `.desktop` file and
  icon from `install-gui`, bytes and offsets in the fixed font, accessible
  names, and a Debian package for the window (weighed against 0034: a
  binary package of its own keeps `situc` free of Qt). Done in run 8
  (a49df435, 265c3dff): every item, the package as `situ-edit-gui`.
- An enum is a choice (26.1114): the image's tail names its members
  (`choices`, section 34), rows read `server (4)`, `--put` takes a name,
  and the window's cells are a searchable combo, a range-checked number
  and a length-capped hex field. Every constraint is pressed with real keys
  through Qt and through qtty (`--keys`); that found Return not closing a
  combo editor and a segfault closing a window mid-edit.

**Run 7 (2026-11-20), what landed** -- asked whether situ has an editor
that opens a schema and a binary:

- The editor of 0034 is whole. `situ-edit` (CLI) edited; `situ-edit-tui`
  now edits too (Enter sets a field, `w` writes `--out`) and opens a
  nested struct over the same bytes; `situ-edit-qt` (now `-gui`; `gui/`, `make gui`,
  Qt Widgets) is built, driving the CLI's JSON and holding no editing
  rule, with nested structs opening in windows of their own. Each
  frontend's writes are held byte for byte to the CLI's.
- From openmlx4's inbox: a sized variant frames its arm in all six
  readers (26.1109), `[remaining]` there before a tail (26.1110), `verify`
  checks tags behind arms, nested structs and chain links (26.1111).
- `make typecheck` was red since run 6 (44 errors, one a real TypeError
  in the registry policy check); green again. **Run the gate with
  typecheck**: run 6's pytest-groups gate left it out.

**Every phase of section 26 is complete, and every aim of section 1 is
served**: accessors in four languages that agree, the capability map, the
advisor, golden vectors and a fuzz harness per target, the layer ladder,
both walkers and the dissector. What a user cannot yet do is listed under
*Open* below, each with what it waits for.

**Run 6 (2026-11-18/19), what landed** -- each a record in
`doc/decision/`:

- From consumers' inboxes. fuzznet: an enum and a member sharing a C stem
  refused only where names really meet (26.1093); a bound naming its own
  enum's arm bare (26.1094); `wire --check` comparing an arm by value
  (26.1095). openmlx4: a variant with its own length measures itself, which
  had lost MFA's CRC32 behind an xz arm in all four backends (26.1096); a
  discriminant or length reads through nested structs at any depth, FS2's
  sentinel (26.1097); no marker for an `at` through checksummed bytes, by
  0051 (26.1098).
- Found by putting those shapes in `test/schema/edges.situ`: a bare
  `default: opaque` answered VERSION in all six readers, agreeing (26.1100);
  both walkers dropped a discriminant one level down at an offset (in
  26.1097); the dissector counted a text number's digits as scalars
  (26.1101); the C builder wrote a `[remaining]` arm as one byte (fb5bbcf3).
- Built: `[chars = "..."]`, the bytes a run may hold, on members and arms
  (26.1099, 26.1105); a `when` may read a `let` (26.1102, new image op
  `LET` 0x0E); argued structs in both walker differentials (26.1103,
  26.1104); a registry's keyspace in the wire contract (26.1106); the
  compiled-outer / walked-inner seam test
  (`test_a_compiled_outer_hands_its_span_to_a_walker`).
- Consumer-clean C: cppcheck over the corpus, knownConditionTrueFalse 102
  to 41 and variableScope 96 to 33 (26.1107, 26.1108, `runtime/c/situ.h`).

**Open, and what each waits for**:

- **What 1.x promises, in writing, is the holder's to give** (2026-12-10). The
  README promises one thing, that the C ABI may change. Proposed, every line of
  it held by 26.1409's test for the schemas 1.0 shipped with:
  within 1.x (1) a schema one release accepts, every later one accepts, and the
  same bytes mean the same; (2) `situc wire` states the same contract; (3) what
  the generated code declares in C, C++, Rust and Python stays, under its name
  and signature, while more may be added and a copy may gain members; (4) an
  accessor's answer changes only where it was wrong, and `CHANGELOG.md` says
  so. Not promised: the text of a generated file, of a diagnostic or of the
  map; the C ABI, so generated code and runtime come from one `situc`; a packed
  image read by a walker of another format version; a malformed message still
  being accepted. Recommended as it stands, from the day it is given: (3) is
  the costly one, and nothing since 1.0 has needed to break it. Until then the
  test holds it and nobody has been told.
- **Whether to refuse a schema no message satisfies** (26.1420): a nested
  struct that takes the rest of the frame with a member behind it. All readers
  refuse every message of it, and 1.0 accepts the schema, so refusing it waits
  on what 1.x promises, above. Recommended: refuse, with the remedy named.
- **What a setter of a `skip` member does with a skipped byte: settled and
  built** (holder, 2026-12-11; 26.1432). C and C++ write nothing, Python
  raises and Rust panics, every setter keeping its 1.0 signature.
- **A member named like an accessor its class has: settled and built in C++,
  Rust and Python** (holder, 2026-12-12; 26.1448, 26.1451). `u8 x_count; T
  x[x_count]`, or a member called `validate`, gives that member's accessors
  a trailing `_` in the language that has the name, read from the emitted
  code, so a schema that built keeps every spelling. Python still refuses a
  member sharing its name with a type or an enum value, which no rename of
  the member alone mends. Open for 1.x: a method a later release adds can
  now rename a member that took its name, where before the schema stopped
  building -- (3) above should say which.
- **Validation as one pass, for deep recursion** (run 28, 2026-11-26;
  the holder asked for it 2026-11-30, C first). Done in C (26.1196,
  nested JSON 0.71 to 24.9 MB/s), C++ (26.1198, 0.47 to 20.4), Rust
  (26.1199, 0.56 to 24.3) and Python (26.1200, 2.0 to 50 KB/s). What
  it costs is code: the generated checks grow by the fast ones (json's C
  object at `-Os` 16.8 to 22.7 KB). `situc build --no-one-pass` leaves
  them out (26.1201), so the trade is each deployment's.

- From claude-guidelines' inbox messages of 2026-11-24 (20261124T2059Z,
  T2111Z, T2112Z, T2114Z), the GUI and packaging conventions the holder
  set that day. Done: (a) PNGs at 16, 22, 32, 48, 64, 128 beside the
  SVG, rendered with inkscape into `packaging/icon/`, and (c) the id is
  `se.vibes.situ-edit-gui` -- the program's name, since the menu entry is
  the editor and not the compiler -- with the old names removed on
  install and uninstall; (b) the window icon falls back to that SVG,
  compiled in through `gui/gui.qrc`, so a build run from the tree and the
  GUI tests under offscreen have one (`--window-icon` says which); (d)
  a hand-written manual page for `situ-edit`, `situ-edit-tui`, `situ-walk`
  and `situ-edit-gui` in `packaging/`, installed by `install` and
  `install-gui`, the Debian lists naming each page (`situc.install` had
  claimed all of `usr/share/man`). lintian over a deb rebuilt from
  d7e3ce5b, `-I --pedantic`: no warning or error in the four packages;
  info only, the window's `hardening-no-bindnow` and an example's
  `designed.txt` under `/usr/share/situc`.

- The rest of the cppcheck noise: 22 `e != SITU_OK` need cppcheck's
  cross-function view of an arm whose `required` cannot fail; 12
  `size == 0u` guard an empty struct's walk from looping and stay unless
  the size is known nonzero; 33 `pos` scopes per generated function. Each
  is noise in a consumer build, not behaviour -- taken up again when a
  consumer reports one.
- The dissector computes a `let` in `UInt64` (26.1112), over a field of up
  to 64 bits, and a `when` reads one of any width (26.1133, 26.1151); a
  `let` over a text number or a token is declined, and so is a rule that
  compares a possibly negative value with a possibly huge unsigned one
  (26.1153).
- `situc map` does not describe a registry; its contract is in `wire`,
  and `situc doc` lists its keys, cells, bounds, defaults and summaries.
- Coverage-guided fuzzing of the Rust and Python harnesses: built
  (26.1132), `make fuzz-python` and `make fuzz-rust`; atheris and
  cargo-fuzz are user-level installs here (holder, 2026-11-21). And of
  the Python walker against the Python reader, `make fuzz-walker-differ`
  (26.1142).
- Schema-driven storage for fuzznet (derived rows, 0070's storage notes)
  is fuzznet's to ask for; told via its inbox.
- **The order of register accesses: built (26.1265, 26.1272)**, from
  openmlx4's proposal (inbox 20261205T1938Z). A `sequence` declares it
  and `situc verify <schema> --trace <file>` holds a recorded trace to
  it; `any`, `repeat`, `either` and a named sequence hold openmlx4's
  real query and burn traces. Bounds are counts, which is all openmlx4
  holds (inbox 20261206T1541Z: no timestamps). (c), the SPI order over
  transactions told apart by the command's value, holds both real
  traces since a `read` takes field values and a field a bit slice
  (26.1273). (d), HCR's mailbox, holds `config query`'s trace with what
  exists: openmlx4 made `hcr_out_param_h`/`_l` `[rw]`, as its driver and
  mstflint write them (its cce1b40; `verify --trace` had reported the
  disagreement, 26.1274). openmlx4 carries all of them in `crspace.situ`
  (3c5be92, cce1b40), and its schema-check holds a query, a burn and a
  config query to them with 0 problems; its real card's Micron part
  erases with SE (0xd8), so its erase step is an `either`. The failsafe
  burn's order over values (erase the new slot, magic last, boot
  pointer, invalidate the old) is **open again** (holder via openmlx4,
  inbox 20261208T0032Z, superseding 20261206T1541Z's "the power-cut
  sweep holds it": one hand wrote the sweep and the burn). Bindings and
  conditions are built (26.1314), and so is the order over whole
  transactions, as a use's conditions and a root spanning lock sessions
  (26.1315), held to openmlx4's real burn; adopting it is openmlx4's.
- **A named value's comparison orders as its operands are: settled and
  built** (holder, 2026-12-11, asking why the comparisons were not cast;
  26.1431). Signed where an operand may be negative, unsigned where neither
  may, refused where one may be negative and the other may reach 2^63; and
  `/`, `%` and `>>` by the same rule (26.1433).
- **CoAP as RFC 7252 sends it: built** (26.1260-26.1264). The payload
  marker is `end = 0xFF` on a `tlv` region; the extended option header is
  `tag_extend`, read by the four backends, both walkers and the
  dissector (Wireshark agrees), and written by the item writer. The
  `tag_type`-as-struct proposal was not needed.
- **Writing one TLV item from its parts: settled and built** (holder,
  2026-12-05; 26.1255). The tag's encoder is derived from `tag_decode`,
  not stated, and every walked region gets an item writer in all four
  backends except where the decode does not invert or the byte order is
  in the message. Keeping an unknown item byte-identically needs nothing
  new: copy it by its extent.
- From openmlx4 (inbox 20261119T1237Z and T1253Z, against 75d34362).
  Fixed: a run in a sized arm and a default-only arm (26.1109);
  `[remaining]` in a sized arm with a member after the variant (26.1110);
  `verify` checks a tag behind an arm, one struct down and along a chain
  of links placed by `at` (26.1111). Settled: (c) a looping chain read
  as DEPTH at `[limit]` before its `refuse backwards` rule was asked; it
  is CONSTRAINT now, the rule order unchanged (26.1254, which has why
  the order stays). Open: (d) a checksum whose tag sits in a nested
  header and covers the header, BOOT2 and each section the chain reaches
  -- in scope (holder, 2026-11-20), gated part by part in 26.1117: its own
  bytes as 0xFFFF already exist (`[self_as]`); a tag covering bytes outside
  its struct is built (part B: `covers(after)`, `covers(message)`, in all
  four backends, both walkers and the editor); coverage along a chain
  (part C) is not needed -- openmlx4 measured all nine NVIDIA images back
  to back, one CRC16 over `[0, image_size)` matching each (inbox
  20261122T1417Z, 26.1117 amended); (e) a failsafe flash's
  chunk interleave, whose chunk size is read from inside what it permutes
  -- a scope question, low priority. Scope settled (holder, 2026-11-24):
  in scope if streaming needs it. fuzznet, asked the same day, needs no
  stream carried in fixed chunks alternating with another's -- its pieces
  interleave on the wire but are told apart by fields, which `reassemble`
  states -- so the failsafe flash's interleave stays out of scope until
  a stream needs it. Also told: a schema with an
  unbounded codec builds Python only at `--layer edit`, and a view-layer
  gate then reports "no vector to run it on" with the reason only in
  stderr.

**How the gate was run this session, and the traps met** (memory has the
long form): `make check` is reaped on this machine, so the gate runs in a
worktree as four pytest groups, three `test_walker_c` selections,
`make test-c` and `make cross-test` in parallel, each under its own
`timeout`. A targeted subset missed a list membership twice
(`PLACED_ATTRS`, the arm census) -- only the full gate saw it. A value
kept on the C emitter was overwritten by a nested `_required`; thread such
facts as arguments. Never edit the tree a suite is running from.

## 1. What Situ is

Situ describes the exact byte layout of data that already has, or is being
designed to have, a specific binary representation: wire protocols, packet
formats, on-disk records, and memory-mapped hardware registers.

From a `.situ` schema, `situc` generates:

- accessor code for reading and writing fields, in C, C++, Rust and Python
- a **capability map**: for every field and region, which operations are
  possible and, when an operation is not possible, precisely why
- design advice: concrete, costed schema changes that would restore lost
  capabilities
- test scaffolding: golden-vector tests and a fuzz harness per schema

How much of a schema becomes code is the consumer's choice, made at
invocation: `situc build --layer` runs from `view` -- zero-copy accessors over
a buffer the caller owns, and the default -- up to `drive`, a send and receive
loop carrying the schema's own correlation and timing contract. A schema may
describe more of a protocol than a given consumer wants generated, and none of
the upper rungs is emitted unless asked for. See
`doc/decision/0032-the-layer-ladder.md`.

Three properties distinguish it from everything in Section 3:

**Capability inference.** The schema declares structure; the compiler derives
what the generated API is permitted to expose. A field that cannot be mutated
in place does not get an in-place setter. The absence is deliberate, explained,
and assertable.

**Mixed paradigms in one schema.** Positional (fixed-offset), indexed
(offset-table), and schema-free (TLV/opaque) regions coexist. Each region
contributes different capabilities, and the compiler tracks the consequences of
mixing them rather than forcing the author to pick one model for the whole
message.

**Design feedback as a product.** The compiler is not only a code generator; it
is an advisor that tells the protocol designer which of their choices cost them
static addressability, what that cost is in bytes, and what to change. Making a
protocol *less dynamic* is a supported workflow with tooling behind it.

## 2. Non-goals

- **Not a wire format.** Situ owns no encoding. It describes formats that exist
  or are being designed independently. There is no "Situ encoding". Note that
  generating *codec implementations* (Section 13.4) does not violate this: those
  implement someone else's standard code, chosen by the schema author.
- **Not a serialization library for language-native objects.** No reflection,
  no object graphs, no cyclic references, no interning.
- **No automatic schema evolution.** Compatibility across versions is explicit
  (Section 19), not implicit. Situ never preserves unknown fields *silently*:
  they are rejected by default, and Section 14.5 says why that is a security
  position rather than an oversight.

  **Retaining them is on the roadmap, at the lowest priority** -- the
  copyright holder's decision 2026-10-29, which replaced "never". A format
  that carries fields its reader does not understand has a smell, so this is
  opt-in and discouraged rather than refused outright. `unknown = preserve`
  already parses and carries an unknown TLV item, and a region can be
  rebuilt item by item with the unknown ones copied through unchanged in
  their positions: one item is written from its parts (26.1255) and an
  unknown one by its extent. What is still missing is the canonical side,
  which needs an ordering rule as well (9.7).
- **No dynamic allocation in the freestanding backends.** C, C++ and Rust
  generated code does not allocate: no `malloc`, no hidden arena, no growable
  buffers, callers supply memory. This is invariant 4, and it is what makes an
  offset a constant and an operation *absent* rather than refused.

  **Python is the exception, and it is stated rather than tacit.** Its data
  model has no non-allocating spelling -- a list is the language's, not
  situ's. It is bounded rather than free: the materialized walk stops at the
  schema's `max` where one is declared, and at the buffer otherwise, which is
  the same quantity C's index array holds. What C requires and Python does not
  is that the quantity be a *compile-time constant*, which is why
  `--materialize` needs `max` in three backends and not the fourth (26.30).
  This paragraph exists because "ever" was written before that backend did,
  and was read as covering it.

  Open, and enumerated in
  `doc/decision/0031-where-allocation-is-unavoidable.md`: a `coded` region
  whose `expansion = unbounded` cannot report its output extent without
  decompressing, so it is the one case no measure-then-allocate pass can
  serve. Whether it earns a caller-supplied allocator is undecided.
- **~~No recursive types in v0.~~ Superseded: recursive types are permitted
  where the schema states a depth** (`doc/decision/0054-bounded-recursion.md`,
  the copyright holder's decision 2026-09-06). The reasoning that produced the
  refusal was sound and none of it needed a prohibition: size computation,
  capability computation, `--owned` and the walkers all need a *bound*, and a
  bound is what a declared depth is. Recursion with no declared depth is still
  refused, with the same diagnostic and a remedy attached -- a format whose
  nesting is unbounded is one whose worst case nobody has considered, which is
  a finding rather than a gap in the language.

  Two depths, because they answer different questions and situ has already
  drawn this line twice. `depth = N` is the format's own limit, so a deeper
  message is malformed and it is what makes `size_max` a number. `limit = N`
  is this build's cap, so a deeper message is well formed and refused anyway,
  under its own error class -- the same separation `SITU_ERR_TRUNCATED` keeps
  from `SITU_ERR_BOUNDS`, and that `SITU_WALK_UNSUPPORTED` states outright as
  "a statement about this build rather than about the bytes". The walker has
  carried `WALK_DEPTH_MAX` since it was written; this is that mechanism
  reaching the compiler, not a new one.

  **Implemented, in all four backends**, for a struct that names itself and
  for a cycle of them. Each extent carries a depth and the run's span passes
  it on, so the recursion is bounded by the schema rather than by the
  message's own length. Measured identical across C, C++, Rust and Python
  (26.283) -- and across all three shapes a recursion takes, which took
  another pass: `[depth]` shipped exercised on a counted run alone, and the
  `while` run and the record run are separate emitters that had never been
  compiled (26.288).

  **`validate` refuses a too-deep message in all four**, under two verdicts:
  past the format's `[depth]` it is malformed and gets a constraint error,
  past this build's `[limit]` it is well formed and refused anyway under
  `SITU_ERR_DEPTH` (26.284). The extent could not host that refusal, and a
  *length* may not be capped by `[limit]` at all -- a cap on a length can
  only truncate.

  **Both walkers read the schema's depth** from a side table in the packed
  image, at every site rather than one (26.286) -- and spend it at the same
  rate, which they did not at first: C counted hops through its own file
  rather than levels of struct, so `[limit = 8]` bought four levels there
  and eight in Python (26.287). Both run shapes are walked, counted and
  `while`, and a message past the ceiling is `cannot-say` in both rather
  than a verdict -- the reader's refusal is not a judgement on the bytes.

  **Mutual cycles are described** (26.288, amending 0054). Every struct in
  a cycle declares the same `[depth]`, which counts nested structs rather
  than turns; a cycle that disagrees, or that states `[limit]` on some of
  its structs and not the rest, is refused. All six descriptions stop on
  the same message, which they did not before: the walkers counted structs
  where the generated code counts edges, and no test spanned the two
  layers.

  **A cycle through a variant arm is one too** (26.289), which is how a
  tagged tree is written -- `example/json` is the worked case, and the
  refusal it replaced rested on a proxy: a variant with no maximum reads
  as unbounded, and a recursive arm has none for a different reason. The
  arm carries `opaque` now and the check asks it.

  **A format with no maximum states `[limit]` alone** (26.1047, the
  holder's word 2026-11-17, superseding 0054's refusal). openmlx4's FS2
  ends its list on a sentinel and sets no section count, so its
  `[depth = 64]` called a legal 65-section image malformed. With `[limit]`
  alone, past the limit is DEPTH in every backend and never CONSTRAINT,
  and a cycle states it on all of its structs or none. A `[limit]` on a
  struct that does not recurse is still refused.

  **The chain itself builds and runs in all four backends since 26.1041**
  (2026-11-17). FS2's section list is a recursive member placed by `at`:
  `chain following at head.next;` under `[depth = 8]`, and every backend
  had walked it as though it followed `data` inside the frame, so nothing
  compiled. A located member adds nothing to its struct's extent now, and
  the depth probe follows it through the message as `validate` does, so a
  chain that loops back is CONSTRAINT rather than a hang. **And it ends
  on a sentinel since 26.1044**: one struct placed by `at` may be a
  variant arm, so openmlx4's `next == 0xFF000000` is
  `case 0xFF000000: nothing none; default: chain following at
  head.next;` -- the grammar's own spelling of an optional member. All
  six readers agree on such a chain but for depth, where the walkers
  cannot say (26.1043). A located run of structs, the other spelling
  that looked possible, compiled in no backend and is refused by name.
  FS2's rule that the list goes forward is a `when` reading
  `offset(chain)`, where the link sits (26.1045). The link sits inside
  the section's `authenticated body`, which an `at` may read as a
  discriminant may; checking the CRC first is the caller's, as fs2.c
  does. Only a `sealed` or `coded` interior is refused (26.1046).
- **Not a parser combinator library.** The schema is declarative and the layout
  solver is a compiler pass, not a runtime interpreter. That is a statement
  about `situc` rather than about everything that may read its output: a packed
  layout image and a separate program that walks one is a late-stage feature
  (26.33), decided in `doc/decision/0026-runtime-image-and-interpreter.md`
  and kept out of this compiler for the reason recorded there -- these
  invariants keep exactly one master.
- **Not a reader of inexact content.** A payload whose meaning the bytes and
  a stated rule do not decide -- natural language, a heuristic, a guess -- is
  described as an exact envelope around an opaque region, and read by
  someone else's code (`doc/decision/0072-an-exact-envelope-around-an-inexact-payload.md`).
- **No behaviour the schema did not state.** A `.situ` file describes the
  protocol, and that includes its conversation: which message answers which
  (0030), and at the upper rungs of the layer ladder the retransmission and
  timing contract too. Both endpoints must agree on those, which is why they
  are wire contract rather than deployment settings, and why they live in the
  one file `situc diff` already holds to its predecessor.

  What situ never does is supply a fact nobody declared. There is no default
  timeout, no implicit retransmission, no inferred correlation. Where a schema
  states no policy the generated code has none -- absent, not guessed, exactly
  as a missing setter is absent rather than silently unsafe. A deployment may
  override a declared **value** at `situc` invocation; it can never introduce
  a **shape**. See `doc/decision/0032-the-layer-ladder.md`.

  How much of that description becomes code is the consumer's, not the
  schema's: `situc build --layer` defaults to `view`, which emits none of the
  conversation machinery even where a schema states it.

  This bullet exists because the position had to be established by grep
  before it was written down, and a reader who tried got it wrong -- claiming
  situ "does not run a protocol" -- and propagated the error into two other
  projects. It has since been wrong in the other direction here, reading the
  layer choice's absence from the schema as behaviour's absence from it.
- **~~Not a replacement for protobuf semantics.~~ Superseded: situ aims to
  handle the protobuf use case completely** -- the copyright holder's
  decision 2026-10-29. Situ describes the protobuf wire format (Section 9.7)
  and imports `.proto` files to produce such a description (Section 19.2). A
  workflow that breaks where protobuf's works is an implementation fault to
  fix, not a limit of scope.

  The earlier wording listed what situ "does not adopt": protobuf's identity
  model, its unknown-field retention and its evolution story. Read those now
  as **gaps, not refusals**. Unknown-field retention is the lowest-priority
  item on the roadmap (the bullet above). Evolution stays explicit (Section
  19) rather than implicit.

  **Weigh protobuf-specific work against the chance that it stops
  mattering.** Also the holder's, the same day. Situ may quickly supplant
  protobuf, and work spent reproducing protobuf's own conventions is wasted
  once people stop using it. So prefer fixes that serve every format of the
  same shape. A `tlv` region that validates nothing hurts CoAP as much as
  protobuf (26.737). Build a protobuf-only convention only when a real
  workflow needs it.

  More broadly, situ is **for most purposes already a superset** of the
  format descriptions it sits beside: RFC layouts, schema languages and
  register description languages. Once situ is mature, it will be one
  outright. What it leaves out on purpose -- silent retention of unknown
  fields, nesting with no declared bound -- the holder counts as poor design
  better left behind rather than as ground to make up. The exact parts of a
  specification belong in the schema, and its abstract parts -- rationale,
  meaning, receiver behaviour -- stay as comments in the same file. Each
  known gap is an item to close rather than a boundary.

## 3. Positioning

| System | Describes arbitrary formats | Mutation | Fixed layout | Bit fields | Side effects | Capability inference |
|---|---|---|---|---|---|---|
| Protobuf | no | rebuild | no | no | no | no |
| FlatBuffers | no | limited in-place | yes | no | no | no |
| Cap'n Proto | no | builder | yes | no | no | no |
| SBE | no | in-place | yes | partial | no | no |
| Kaitai Struct | yes | read-only | n/a | yes | no | no |
| Construct (Py) | yes | parse/build | n/a | yes | no | no |
| ASN.1 (DER) | yes | rebuild | no | no | no | no |
| SystemRDL / SVD | registers only | in-place | yes | yes | yes | no |
| **Situ** | **yes** | **inferred** | **where possible** | **yes** | **yes** | **yes** |

Two specific lessons from prior art that shape the design:

**Canonical encoding cannot be retrofitted.** Protobuf's own documentation
states that its serialization is not and cannot be canonical, and that hashes
of serialized messages are unstable across schema changes, build flags, and
library versions. The primary obstacle is unknown-field retention: bytes fields
and nested messages share a wire type, so a parser cannot know whether to
recurse. ASN.1 needed DER as a separate encoding for the same reason. Situ's
positional layout makes canonical encoding a structural property rather than a
convention -- there is exactly one valid encoding of a given value. This is
free, and it is a headline feature for any signing or MAC use case.

**The eventual scope includes generating the codecs themselves.** Once tier 2
(Section 13.4) exists, Situ overlaps territory currently held by SDR and FEC
toolchains (liquid-dsp, libfec, ISA-L) and by CRC generators (pycrc, crcany).
Nothing in that space carries capability reasoning, and nothing in the schema
space generates line codes or FEC. The property signature is what lets both live
in one tool without the layout solver ever learning what a convolutional code is.

**Describing protobuf is the language's hardest conformance test.** Protobuf is
the worst case on nearly every capability axis: unbounded size, dynamic offsets,
sequential access, no stable addressing, and non-canonical for at least five
independent reasons. If Situ can describe it faithfully and then report exactly
why each capability is weak, the lattice is sound. Section 9.7 makes this an
acceptance test, not merely a feature.

**Register description languages solved the hardware half already.** SystemRDL
and CMSIS-SVD have a mature vocabulary for access modes and side effects.
Borrow it (Section 15) rather than reinventing it. What they never did was
unify that vocabulary with wire-protocol description, which is the novel part.

## 4. Core thesis

> A layout is a set of capability claims. The schema states structure; the
> compiler derives which claims hold; the generated API exposes exactly the
> operations the claims support; the author can assert claims and be told, in
> blame-propagating detail, which construct broke one.

Corollaries that drive concrete design decisions:

- **No field numbers.** In protobuf the tag *is* the field identity because the
  wire format is tag-based. In a layout language, position carries identity.
  Numbering adds a second, silently-breakable identity scheme. Names are the
  identity; renames are visible in diffs.
- **Offset pins are assertions, not declarations.** `@ 0x14` does not place a
  field. The solver computes the offset; the pin asserts the computed value.
  This catches layout drift from an inserted field, which is the bug class
  field numbers were incidentally papering over.
- **Refusals must explain themselves.** A missing setter with no explanation is
  hostile. A missing setter plus "no in-place mutation: varint `len` at offset 4
  precedes this field; move `len` after `payload`, or pin it to u16" is the
  product.
- **Static and dynamic are not a binary.** Most real protocols are a dynamic
  outer frame containing static inner records. Frame-relative staticness is the
  common case, not an exception (Section 12.2).

---

## 5. Language overview by example

Three examples establishing the intended feel. C-struct derived; keywords
carry meaning; brackets carry less-common attributes.

### 5.1 Static header

```situ
target buffer;
endian big;
bit_order msb_first;

const MAX_PAYLOAD = 1500;

enum msg_type : u8 {
    hello = 0x01,
    data  = 0x02,
    close = 0x03,
}

struct flags {
    bit  urgent;
    bit  ack;
    u3   priority;
    reserved u3 [must_be_zero];
}

struct header {
    u8        version  [must_eq = 1];
    msg_type  type;
    flags     flags;
    u16       length   [max = MAX_PAYLOAD];
    u32       seq      @ 0x05;         // pin: assert solver agrees
}

require size(header) == 9;
require absolute_static(header);
require in_place(header.seq);
```

### 5.2 Dynamic frame with static islands

```situ
struct record {
    u32  id;
    u16  kind;
    u16  value;
}

// The header of 5.1 plus the element count this message needs, which makes it
// 11 bytes with `seq` at 0x07.
struct header {
    u8        version  [must_eq = 1];
    msg_type  type;
    flags     flags;
    u16       length   [max = MAX_PAYLOAD];
    u16       rec_count;
    u32       seq      @ 0x07;
}

struct message {
    header  hdr;
    u8      opts[hdr.length];      // dynamic: shifts everything after
    record  recs[hdr.rec_count];   // frame-relative static elements
    u8      trailer[remaining];
}

// A record is fully static once its base is resolved. Assert that:
require frame_static(message.recs[]);
require in_place(message.recs[].value);
```

### 5.3 Sealed packet

```situ
codec aes_gcm_128 {
    granularity = byte;
    length_preserving;          // ciphertext core; tag declared separately
    seekable;                   // CTR-mode core
    authenticated;
    invertible;
    deterministic;
}

struct packet {
    authenticated {
        header  hdr;
        u8      nonce[12];
    }

    sealed(aes_gcm_128, nonce = nonce) {
        u16  inner_kind;
        u32  inner_seq;
        u8   body[hdr.length];  // not `[remaining]`: something follows this
                                // region, and `remaining` runs to the end of
                                // the frame, so it would swallow the tag
    }

    tag u8[16];                 // coverage inferred: all authenticated
                                // and sealed regions in this struct
}

require canonical(packet);
require in_place(packet.hdr.seq);              // outside tag coverage? no --
                                               // will fail; see 14.2
require verify_gated(packet.sealed);           // no parse before verify
```

The regions and the tag are unnamed here, which means they take their keyword
as their name -- which is what lets `require verify_gated(packet.sealed)`
resolve. A struct with two regions of a kind names them:
`doc/decision/0010-region-and-tag-names.md`.

---

## 6. Lexical structure

- ASCII source only. Non-ASCII bytes outside string literals are an error.
- Line comments `//`, block comments `/* */`, nestable.
- Identifiers: `[A-Za-z_][A-Za-z0-9_]*`. Case-sensitive.
- Integer literals: decimal, `0x` hex, `0b` binary, `_` as a digit separator.
- Statements terminated by `;`. Blocks by `{}`.
- Attribute lists in `[ ... ]`, comma-separated, `key = value` or bare flag.
- Indentation is not significant. Tabs for structural indent, spaces for
  alignment (Section 25).

## 7. Grammar (v0, EBNF)

```ebnf
schema        = { directive | decl } ;

directive     = "target"     target_kind [ "append" ] ";"
              | "endian"     endian ";"
              | "bit_order"  bitorder ";"
              | "strictness" "=" strictness ";"
              | "encoding"   ident { "|" ident } ";"     (* section 8.6.7 *)
              | "whitespace" byte_set ";"                (* section 8.6.8 *)
              | "import"     string ";" ;

target_kind   = "buffer" | "mmio" | "file" ;
endian        = "big" | "little" | "native" ;
bitorder      = "msb_first" | "lsb_first" ;
strictness    = "strict" | "lenient" ;

decl          = namespace_decl | const_decl | enum_decl | tokens_decl
              | struct_decl | endian_marker_decl | codec_decl
              | register_decl | register_block_decl | requirement
              | invariant | when_decl | relation_decl | replay_decl
              | reassemble_decl
              | identify_decl
              | impl_decl | varint_decl | pipeline_decl
              | policy_decl | registry_decl | sequence_decl ;

(* One level; nesting is rejected naming its phase. A declaration inside is
   named `outer::header`, and an unqualified reference within the same
   namespace resolves there and nowhere else.
   doc/decision/0012-namespaces.md *)
namespace_decl = "namespace" ident "{" { decl } "}" ;

(* Section 15.2. A register lowers to a struct carrying its bus facts; a
   register_block declares the settings once and disappears. *)
register_decl  = "register" ident [ "@" number ] "{" { reg_setting | member } "}" ;
register_block_decl
               = "register_block" ident "{" { reg_setting | register_decl } "}" ;
reg_setting    = ( "width" | "access_width" | "reset" ) "=" number ";"
               | ( "volatile" | "no_rmw" ) ";" ;

qualified     = [ ident "::" ] ident ;

const_decl    = "const" ident "=" expr ";" ;

enum_decl     = "enum" ident ":" scalar_type [ "[" expr "]" ]
                "{" enum_body "}" ;
enum_body     = { ident "=" expr "," } [ "default" "=" ( "error" | "pass" ) ] ;

struct_decl   = "struct" ident [ attrs ] "{" { member | let } "}" ;

let           = "let" ( uint | sint ) ident [ attrs ] "=" expr ";" ;

member        = field | parameter | reserved | preamble | marker_field
              | block | variant | tag_field | pad ;
pad           = "pad_to" "(" digits ")" [ attrs ] ";"   (* section 8.4 *)
              | "pad_random" "(" digits "," digits ")" scalar_type
                [ array_spec ] [ attrs ] ";" ;    (* 14.7, 0045 *)

parameter     = "parameter" [ radix ] ( scalar_type | ident ) ident [ array_spec ] [ attrs ] ";" ;
                                                 (* decision 0050 *)

field         = [ "peek" ] [ radix ] type_ref [ arguments ] ident [ array_spec ]
                [ skip ] [ until | repeat ] [ located ] [ pin ] [ attrs ] ";" ;
arguments     = "(" argument { "," argument } ")" ;   (* decision 0068 *)
argument      = ident "=" expr ;
located       = "at" expr ;                  (* decision 0042 *)
repeat        = "while" "(" expr ")" [ "|" "end" ] [ "max" expr ] ;   (* section 8.6.6, 26.927 *)
radix         = "decimal" | "hex" | "octal" | "scaled" ;   (* section 8.6.2, 0056 *)
reserved      = "reserved" scalar_type [ array_spec ] [ attrs ] ";" ;
preamble      = "preamble" "u8" [ array_spec ] "=" string   (* 0052 *)
                [ attrs ] ";" ;
tag_field     = ( "tag" | "checksum" ) type_ref [ ident ] [ array_spec ]
                [ "covers" "(" ref_list ")" ] [ "prefix" "(" ident ")" ]
                [ "is" ident ] [ attrs ] ";" ;

block         = "positional"    "{" { member } "}"
              | "authenticated" [ ident ] [ attrs ] "{" { member } "}"
              | "sealed" [ ident ] "(" codec_args ")" [ until ] [ attrs ] "{" { member } "}"
              | "coded"  ident   "(" codec_args ")" [ until ]
                [ "covers" "(" ref_list ")" ] [ attrs ]
                "{" { member } "}"
              | "indexed" "(" index_args ")" "{" { member } "}"
              | "opaque" ident "[" size_expr "]" [ attrs ] ";"
              | "tlv" ident "(" tlv_args ")" [ attrs ] ";" ;

variant       = "variant" ident [ "[" expr "]" ] "switch" "(" expr ")" [ attrs ] "{"
                { variant_arm } "}" ;
variant_arm   = ( "case" expr | "default" ) ":" arm_body ;
arm_body      = "error" ";" | "opaque" ";" | member ;

(* `max` after the brackets bounds a run whose length comes from the frame:
 * `u8 tail[remaining] max 470` (8.6.1, decision 0059). It counts ELEMENTS, as
 * the brackets do, where `until D max N` counts BYTES, as a scan does. The cap
 * is accepted here after any size and refused by the layout on a run something
 * already bounds -- a well-formedness rule rather than a grammar one. *)
array_spec    = "[" [ size_expr ] "]" [ "max" expr ] ;
size_expr     = expr | "remaining" ;

(* Section 8.6.1. Where a member ends when no length says so. The
   delimiter is a string literal rather than an expression: it would
   otherwise have to be evaluated against the data it is being looked
   for in. `max` bounds the scan. *)
until         = ( "until" | "before" ) delimiter { "|" delimiter } [ "|" "end" ]
                [ "max" expr ] ;
delimiter     = string | char ;

(* Section 8.6.8. A run of bytes that may precede a member and belongs to
   it. Single BYTES rather than sequences: a lead runs while the next byte
   is in the set, where a scan matches a sequence. Bare means the file's
   `whitespace` set, and is refused where there is none. *)
skip          = "skip" [ byte_set ] ;
byte_set      = char { "|" char } ;
pin           = "@" expr ;

attrs         = "[" attr { "," attr } "]" ;
attr          = ident [ "=" expr ] ;

(* Section 9.5. Three of a tlv region's arguments carry its item grammar --
   how a raw tag decodes into named parts, how each part sizes a value, which
   tags are named -- and the rest are ordinary attributes. They were kept as
   verbatim source text for a long time, which is why this was `attr { ","
   attr }` and the only thing anything read out of a `switch` was its labels. *)
tlv_args      = tlv_arg { "," tlv_arg } [ "," ] ;
tlv_arg       = "tag_decode" "=" tag_decode
              | "tag_running" "=" tag_decode   (* same shape, other
                                       * scope: `previous` and the
                                       * decoded parts *)
              | "tag_identity" "=" ident    (* decision 0023 *)
              | "tag_extend" "=" tag_extend (* parts read on from after
                                       * the tag, 26.1262 *)
              | "value_size" "=" value_size
              | "known"      "=" known_tags
              | "end"        "=" digits   (* the raw tag that ends the
                                       * region, 26.1261 *)
              | attr ;
tag_decode    = "{" tag_part { "," tag_part } [ "," ] "}" ;
tag_part      = ident "=" expr ;      (* over `tag`, the raw tag, alone *)
tag_extend    = "{" extension { "," extension } [ "," ] "}" ;
extension     = ident "=" "switch" "(" ident ")" "{" extension_case
                { "," extension_case } [ "," ] "}" ;
extension_case = "case" digits ":" ident [ "+" digits ] ;
value_size    = "switch" "(" ident ")" "{" value_case { "," value_case }
                [ "," ] "}" ;
value_case    = ( "case" digits | "default" ) ":" value_rule ;
value_rule    = "self_delimiting"     (* the value carries its own extent *)
              | "prefixed" "(" ident ")"
              | "error"               (* a wire type this schema refuses *)
              | expr ;                (* a byte count over the tag's parts,
                                       * a literal among them. Last, because
                                       * the three keywords above are idents
                                       * and an expression would take them *)
known_tags    = "{" known_tag { "," known_tag } [ "," ] "}" ;
known_tag     = digits ":" ( ident | "{" known_attr { "," known_attr } "}" ) ;
known_attr    = "name" "=" ident
              | "wire" "=" digits
              | "type" "=" ident [ "[" "]" ]
              | "form" "=" ( "run" | "number" ) ;

(* Section 9.3. `base` says what an offset in the table is measured from.
   Absent means the region itself, which is the only choice bounded by the
   region's own extent -- see doc/decision/0024-index-offset-base.md. *)
index_args    = index_arg { "," index_arg } ;
index_arg     = "base" "=" ( "region" | "message" | ident )
              | attr ;

(* `array_spec` and `attrs` both open with "[", so this grammar is ambiguous as
   written: `u8 x [foo];` is either an array of `foo` elements or a scalar
   carrying the flag `foo`. Resolved by the attribute vocabulary, which is
   closed and fixed by the language:

     a bracket group is an attribute list when it holds "=" or "," at bracket
     depth 1, or when it holds exactly one identifier and that identifier is
     an attribute that means something bare. Otherwise it is an array spec.

   "=" and "," cannot occur at the top level of a size expression -- "==" is a
   distinct token and an array has exactly one size -- so only the lone
   identifier is genuinely ambiguous, and the vocabulary decides it. Every
   bare-identifier bracket in this document resolves correctly under the rule.

   A `const` whose name collides with an attribute name is rejected at its
   declaration, which kills the residual ambiguity at the source rather than at
   each use. See doc/decision/0006-bracket-disambiguation.md. A name that
   always takes a value means nothing bare, so it is a size, and a member or
   constant may have it: `u32 size; u8 data[size];` (26.886). *)

type_ref      = scalar_type | ident ;
scalar_type   = uint | sint | float | bitfield | "bool" | "byte" ;
uint          = "u" digits ;          (* u1..u64, non-power-of-2 allowed *)
sint          = "i" digits ;
float         = "f16" | "f32" | "f64" ;
bitfield      = "bit" ;               (* single bit; uN < 8 also bit-packed *)

codec_decl    = "codec" ident "{" { codec_prop ";" } "}" ;
codec_prop    = "length_preserving"
              | "expansion" "=" ( added | "unbounded" | ratio )
              | "granularity" "=" granularity
              | [ "not" ] "seekable" [ "=" seekable ]
              | "authenticated" | "invertible" | "deterministic"
              | "systematic" | "error_propagating"
              | "tag_bytes" "=" digits | "nonce_bytes" "=" digits
              | "key_bytes" "=" digits
              | "kernel" "=" kernel ;
granularity   = "byte" | "stream" | "bit" "(" size_or_any ")"
              | "symbol" "(" size_or_any ")"
              | "block" "(" size_or_any ")" ;
size_or_any   = digits | "any" ;
seekable      = "linear" | "permuted"
              | "blockwise" "(" size_or_any ")" ;
added         = "+" digits [ "bits" ] ;        (* 0046 *)
ratio         = ratio_form "(" digits "," digits ")" [ added ] ;
ratio_form    = "ratio_exact" | "ratio_padded" | "ratio_bounded" ;

requirement   = ( "require" | "assert" ) capability_expr ";" ;

(* One field, and what it derives from. The left side is a path rather
   than an expression: an invariant says which field situ maintains, and
   an equality nobody maintains is what `require` already is. *)
invariant     = "invariant" path "==" expr ";" ;
path          = ident { "." ident } ;
(* Section N, 26.95. A pure predicate over two messages, in temporal order --
   the first parameter is the message seen first, which is what lets a
   dissector say "response to frame N" without a second declaration. `must`
   and not `require`: section 16 gives `require` to the build-time gate and
   this is checked at run time against two views.
   The attribute list is the exchange's retransmission and timing contract
   (26.98), on the relation because the relation already identifies the
   exchange. Stated whole or not at all.
   doc/decision/0030-cross-message-relations.md *)
relation_decl = "relation" ident "(" param "," param ")" [ attrs ]
                "{" { must } "}" ;
param         = ident ":" qualified ;
must          = "must" expr ";" ;

(* Which messages a receiver accepts once (26.1120): a counter window or a
   nonce set, the attributes deciding which. *)
replay_decl   = "replay" ident "(" param ")" attrs ";" ;

(* One message from many datagrams (26.1123): pieces keyed by a relation,
   placed by an index of a count, every bound stated. *)
reassemble_decl = "reassemble" ident "(" param ")" "by" ident attrs ";" ;

(* The order a driver accesses a target mmio schema's registers in
   (26.1265), which `situc verify --trace` holds a trace to. *)
sequence_decl = "sequence" ident "{" { sequence_item } "}" ;
sequence_item = sequence_step
              | "any" "{" { sequence_step } "}"
              | "repeat" "{" { sequence_item } "}"
              | "either" "{" { sequence_item } "}"
                { "or" "{" { sequence_item } "}" }
              | ident ";" ;
sequence_step = ( "lock" | "unlock" | "write" | "read" | "poll" ) ident
                [ "[" field_value { "," field_value } "]" ]
                [ "max" digits ] ";" ;
field_value   = ident [ "[" digits [ ":" digits ] "]" ] "=" digits ;
(* How a file is recognised as this format (26.1124): evidence over a
   struct at the start of the file, each line worth what its role says. *)
identify_decl = "identify" ident [ "(" param ")" ] [ attrs ]
                "{" { evidence } "}" ;
evidence      = ( "sufficient" | "required" | "supporting" )
                ( "extension" string { "," string }
                | "text" ( "utf8" | "ascii" | "csv" | "json" )
                | expr ) ";" ;

(* A predicate over ONE message, a severity, an identity and a default
   rendering. Evaluated once, in `validate`, and at no other point -- so no
   `when` can read another and there is no order to define. The NAME is the
   contract and the text is a default: a consumer with its own catalogue
   keys on the name. A predicate over two messages is a relation, not a
   `when`. See doc/decision/0051-messages-a-schema-carries.md *)
when_decl     = "when" expr severity ident string ";" ;
severity      = "refuse" | "warn" | "note" ;
```

`register_decl` is defined in Section 15.

## 8. Type system

### 8.1 Scalars

- `u1` .. `u64`, `i1` .. `i64`. Non-power-of-two widths are legal.
- `f16`, `f32`, `f64` (IEEE 754).
- `bool` is `u1` with value constraint; `byte` is an alias for `u8` with
  `endian` irrelevant.
- **A width divisible by 8 is a byte-aligned scalar; every other width
  participates in bit packing with the surrounding fields.** So `u24` and `u48`
  are ordinary byte-aligned scalars, and `u3`, `u12` and `u20` are bit packed.
  What decides it is whether the width is a whole number of bytes, not whether
  it is a power of two.
- A bit-packed width above 8 bits cannot fit inside one byte at any offset, so
  it always straddles and therefore always needs `[allow_straddle]`
  (Section 8.2). That is the intended gate: the cost is reported rather than the
  width being refused. See `doc/decision/0005-integer-widths.md`.
- **Fixed point**: `q<int>_<frac>` signed, `uq<int>_<frac>` unsigned. `q16_16`
  is 32 bits, sixteen of them fractional; `q1_15` is the audio convention. The
  width is the sum, so the bit-packing rule above applies unchanged -- `q4_4`
  is a byte and `q2_3` packs.
- **BCD**: `bcd<digits>`, a nibble to a digit, most significant first. `bcd2`
  is one byte and holds 0 to 99, which is what an RTC puts in a seconds
  register. Twelve bits for `bcd3`, so an odd digit count packs.
- A packed-decimal field may declare a width: `bcd2 [bits = 7]` is three bits
  of tens over four of units, which is what a register holding a control bit
  above the decimal is -- a DS1307 spends the top bit of its seconds register
  on Clock Halt and two bits of its hours register on 12/24 and PM. The
  narrowing takes bits from the *top* digit and leaves the rest whole, the
  bound is `4 * (d - 1) < N <= 4 * d`, and `[bits]` on any other type is an
  error: every other type carries its width in its name, and `bcd<d>` names
  digits, which is why it is the one that can be narrowed. Section 8.2's
  packing rules apply to the result unchanged
  (`doc/decision/0027-narrowed-packed-decimal.md`).
- Both cost `repr = ValueConverted`, for different reasons the map states: a
  fixed-point field's stored integer is the value scaled by a power of two, and
  a BCD field's nibbles are digits. Neither generates floating point -- the
  target may have none, and the scale is exact, so the header carries
  `_SCALE` and `_FRAC_BITS` and the caller does the arithmetic in whatever type
  it has.
- A BCD field can hold a bit pattern that is not a number: a nibble above nine.
  The getter cannot report that, so the generated validator checks it, which is
  the only type where reading and validating disagree about what is possible.
- **A `[min]` or `[max]` on either is stated in the domain the getter
  returns** -- the raw stored integer for fixed point, the decoded number for
  BCD -- and never in the other one. So `[max = 100]` on a `q8_8 trim_ppm` is
  100 raw units, a little under 0.4 ppm, and a schema meaning 100 ppm writes
  `[max = 25600]`. That is the same number `validate` compares and the same
  number `VALUE_MIN`/`VALUE_MAX` export, so the three cannot drift apart; the
  caller converts with `_SCALE` where it wants the scaled figure, which is
  what those constants are for.

  Stated here because it was not stated anywhere, and the absence had already
  produced a wrong sentence in the compiler: bounds on these two types were
  withheld from the exported constants on the grounds that "the getter's value
  is scaled or decoded", which is false of fixed point in every backend and
  contradicts the bullet above. Settled by the copyright holder 2026-09-06.
  Note that `rtc.situ`'s own comment describes `trim_ppm` in the scaled domain
  -- "-128 to just under +128 parts per million" -- which is the reading a
  person naturally has and the reason this needs writing down rather than
  inferring.

### 8.1.1 Variable-length integers

Required, not optional: describing protobuf (9.7) is impossible without them,
and they are common in compact protocols generally.

```situ
varint_type leb128 {
    encoding  = leb128;         // base-128, low group first, continuation bit
    max_bits  = 64;
    minimal;                    // shortest encoding only; omit to allow padding
}

varint_type zigzag {
    encoding  = leb128;
    transform = zigzag;         // signed mapping, protobuf sint32/sint64
    max_bits  = 64;
    minimal;
}
```

Capability consequences, which are severe and must be reported clearly because
this is exactly the construct users reach for without understanding the cost:

- `size := Bounded(1, ceil(max_bits / 7))`
- **every following member in the frame** gets `offset := Dynamic`,
  `address := Unstable`
- `mutate := InPlaceSlack` when the new value encodes to the same length,
  `Shifting` otherwise
- `minimal` is required for `canonical`. Omitting it (which protobuf's wire
  format does permit) sets `canonical := NonCanonical` and must be reported with
  the reason "non-minimal varint encodings accepted".
- `access` of an array of varints is `Sequential`, never `Random`

**The array form is implemented, as of 26.683**, and that sentence is what
says what it costs: `uvar v[n]` emits a count, a span, a minimum span and
an `_at` that walks, in all four backends and both walkers. It had been
documented and unimplemented, which is worse than either -- six readers
agreed about it by all being wrong the same way.

**Two gaps stood beside it, both in what the IMAGE carried about a varint
rather than in the construct, and both are closed by 26.687.** The flags
byte stated `minimal` and `be128`, `image.py` read only the second, and
the transform had no bit at all -- so both walkers answered a `svar`'s raw
groups where four backends answer the decoded value, and took a padded
encoding all four refuse. `edges.varint_signed` and
`edges.varint_canonical` are the fixtures that were missing, and all six
readers agree on them now.

**`uvar v[remaining]` fills what the frame leaves** (26.742). A bare
`[remaining]` states BYTES rather than a count, and varints have no stride
to divide bytes by, so the count is the whole varints from the run's start
to the end of the view -- a walk, which is the cost a Sequential run
already names. An element the frame cuts short is not counted, and
`validate` refuses that frame in all four backends and both walkers. The
construct crashed the compiler until 26.691, then C answered a constant
zero count (26.733), then all four declined it until the walk arrived.

**A third encoding has no continuation bit.** `encoding = quic` is RFC 9000's:
the top two bits of the first byte say one, two, four or eight bytes, so
`max_bits` is 6, 14, 30 or 62 and `max_bytes` is refused (26.919).

**And three have a marker.** `encoding = der`, `compactsize` and `lenenc` are one
read over three published tables: a first byte below a threshold is the value, and
above it a marker for how many bytes hold it (26.921).

**And three start inside a byte.** `encoding = cbor`, `hpack` with `prefix = N`, and
`bertag` take the low bits of a byte whose top bits are bit fields stated just before
them, and the number counts that byte (26.922).

**And the rest say their own form (26.925).** `sleb128` is DWARF's and WebAssembly's
signed number, `ebml` and `ebml_id` Matroska's size and element ID, `utf8` a number
spelled as a code point, as FLAC's frame number is, `bijective128` git's delta offset
and Bitcoin Core's VARINT, and `lebprefix` with `prefix = N` the size that shares its
first byte in a git pack.

**Two encodings, and what a declared `max_bytes` means.** `be128` is the same
shape with the high group first: ASN.1's identifier octets, MIDI's delta times,
SQLite's record varints. A format may also cap the encoded length below what
seven-bit groups would need, and `max_bytes` says so:

```situ
varint_type sqlite_varint {
    encoding  = be128;
    max_bits  = 64;
    max_bytes = 9;      // the ninth byte carries eight bits and ends the value
}
```

The bytes before the last carry seven bits each and the last carries what is
left -- here 64 - 7x8 = 8. Eight bits leaves no spare bit for a continuation
flag, so that byte is read whole and ends the value whatever its high bit says.
That is SQLite's ninth byte, and it falls out of the arithmetic rather than
being a second thing to declare. Too few bytes for `max_bits` is an error, and
so is a byte the range can never reach.

The advisor's varint suggestion (18.2) applies here: if a varint field carries a
`max` constraint, report the fixed-width alternative and its true cost. For
`max = 1500` a varint costs two bytes across most of its range anyway, so `u16`
is free and restores static offsets for everything after it.

**Reading one, and the bug that hid behind not reading one.** C emits two
accessors per varint field, because a varint answers two questions and a caller
usually wants one of them: `_get` decodes the value, and `_len` says how many
bytes it occupied. Everything after it in the frame is measured through `_len`,
which is what `offset := Dynamic` costs here -- a read, not a scan. `_get`
refuses a truncated value with `SITU_ERR_BOUNDS`, and where the type declares
`minimal`, a padded encoding with `SITU_ERR_CONSTRAINT`: a canonicality claim
nothing enforced would be a comment.

There was no accessor at all before, and the note said so on a defensible
argument -- emitting one would pretend the width is fixed. The note was the
smaller half of the problem. Three separate places computed a length for a
varint and all three returned **zero**:

| | consequence |
|---|---|
| `_length_expression` | every member after a varint was placed as though it occupied nothing, and read the varint's own bytes |
| `_count_expression` | `u8 payload[n]` for a varint `n` was a zero-length field |
| the field scope | a varint never entered it, so `u8 payload[n]` was refused with "no fields are in scope at this point" |

The first is the one that matters. `struct s { u8 kind; v n; u16 after; }`
generated an `after` accessor that looked like every other one and returned the
varint's bytes -- no diagnostic, no refusal, a plausible number. Situ's whole
argument is that an operation it cannot support is absent rather than wrong,
and here the absence of a varint accessor was read as "this construct is not
finished" while the members *around* it went on being generated confidently.

A gap that is declared in one place and silently wrong in another is worse than
either. What kept it invisible is that no example used a varint field: protobuf
declares `pb_varint` as a tlv `tag_type`, which the walk reads without ever
placing a member. `example/sqlite` is what asked for it (9.3).

**The other three backends had the same hole and a different bottom.** A varint
classified as `Member.NOTHING` -- it has no `scalar`, so it fell past every
branch -- and C++, Rust and Python emitted *nothing at all* for the member: not
an accessor, and not the note saying why. A member that simply vanishes is the
one shape a reader cannot ask about. But the member *after* it fared better
than C's: all three said "its offset cannot be resolved" and emitted nothing,
which is the safe half of the same gap. C, which does not ask the shared
classifier, placed it at zero instead.

So the assumption that three backends shared C's bug was wrong, and the reason
they did not is invariant 20 pointing the right way for once: they ask
`traverse.classify`, which had no answer for a varint and said so, while C
answered on its own and answered wrongly. There is a `Member.VARINT` now.

Each reads one in its own idiom: an `err` and an out-parameter in C++, a
`Result<u64>` in Rust, a property that raises in Python. All four refuse a
truncated value, refuse a padded one where `minimal` is declared, and decode
`zigzag` as signed. Checked against the cells in `example/sqlite/vectors.txt`,
whose varints are one byte each -- where `leb128` and SQLite's encoding agree,
and nowhere above 127.

### 8.2 Bit packing

- Fields narrower than 8 bits, and any `bit`, pack into the current byte
  according to the active `bit_order`.
- `bit_order msb_first` fills from the most significant bit of each byte.
- A field that would straddle a byte boundary is legal only if the enclosing
  struct declares `[allow_straddle]`; otherwise it is an error, because
  straddling silently forces multi-byte read-modify-write.
- Bit packing always sets `repr = ValueConverted` and `atomic = NonAtomic`
  for the affected fields (Section 11.1).

### 8.3 Endianness and bit order

- Both are scoped, and the scope is **positional**: a directive applies to the
  declarations that follow it and to nothing before it. A second directive
  changes the scope from that point on rather than rewriting what came before,
  which is what lets one file describe a protocol whose layers disagree about
  byte order. Overridable per struct via `[endian = little]`, and per field.
- Endianness applies to multi-byte scalars only.
There are three distinct endianness situations, and conflating them was an
error in an earlier draft of this document. They are separate constructs:

**1. Fixed endianness.** `endian big` / `endian little`. Compile-time known.
`repr = MemoryIdentical` when it matches the host, `ValueConverted` otherwise.
Fully canonical.

**2. Host endianness with no marker.** `endian native`. For in-memory and
same-machine IPC formats where host order is the point. Sets
`canonical = NonCanonical` for the containing struct, because the encoding
depends on the host. Requires `[allow_host_dependent]` on the struct so it
cannot be reached by accident.

*Whose* host is the question this construct invites and does not answer well.
`native` means the machine the generated code is compiled for, resolved by the
C compiler through `SITU_HOST_BIG` and never by situc -- those are different
machines on every cross build, and a generator that baked in its own order
would emit code that reads the wrong bytes on the target while compiling
cleanly. But that still leaves `native` describing the *writer's* order, and a
writer is not always the machine that matters: a server producing frames for a
weaker client wants the client's order, which is not its own.

So `native` is the wrong tool whenever the bytes leave the machine. Name the
order outright when it is known -- a schema that says `endian little` because
the client is little-endian is describing the format rather than the builder --
and use a marker when it is not. That is what the requirement for
`[allow_host_dependent]` is for: it makes reaching for `native` deliberate.

**3. Runtime-resolved endianness via a byte-order marker.** This is the TIFF
`II`/`MM` pattern, and it is a first-class construct:

```situ
endian_marker byte_order : u16 {
    little = 0x4949,        // "II"
    big    = 0x4D4D,        // "MM"
}

struct tiff_header [endian = from(byte_order)] {
    endian_marker byte_order;
    u16 magic  [must_eq = 42];
    u32 ifd_offset;                 // interpreted per byte_order
}
```

The compiler emits, per marker type, a host-order constant and accessor so a
writer can populate the field:

```c
#define SITU_TIFFHEADER_BYTE_ORDER_HOST  0x4949   /* on a LE build */
uint16_t situ_TiffHeader_byte_order_host(void);
```

This is what "endian native produces a variable that populates a header field"
means concretely: the marker value is derived from the build's host order, and
writers use it rather than hardcoding.

Capability consequences, which are mercifully narrow:

- `repr := ConditionallyConverted(byte_order)` for every field in scope. The
  swap decision is a parse-time branch on one already-read field.
- **`offset` and `size` are untouched.** Endianness never changes extent, so
  runtime-resolved endianness does not cost static addressability. This is the
  saving grace and the reason the construct is cheap to support.
- `canonical := CanonicalGiven(byte_order)`. Two byte sequences encode the same
  value at the format level, but exactly one does given the marker. See 11.1.
- Generated getters for these fields return by value only, never by pointer.
- A `must_eq` constraint on a field in marker scope is validated after the
  marker resolves, not before.
- A marker equal to neither literal is refused by `validate` as a
  constraint (26.964). Reads still take it as big; a read is not a verdict.
- An order may be named more than once where a format writes several
  values for it -- pcap's nanosecond magics (26.975); the first is what a
  writer emits.

**A struct inside a marker's struct takes the order as an argument.** A
marker governs its own struct's members; a struct used inside it reads in
whatever order it states for itself. Where that has to be the marker's --
every record of a pcap file, every entry of a TIFF directory -- the struct
takes a parameter typed by the marker and reads from it (26.961):

```situ
struct record [endian = from(order)] {
    parameter magic order [stream];
    u32 incl_len;
    u8  data[incl_len];
}
struct pcap [endian = from(magic)] {
    endian_marker magic;
    record(order = magic) packets[remaining];
}
```

The argument is the marker as the caller read it, big-endian, and is
compared against the literal the marker declares. It must be `[stream]`:
it decides how a length reads, so it moves members. `from(m)` naming
neither a marker among the struct's members nor such a parameter is
refused.

### 8.4 Alignment

- Situ does **not** insert implicit padding. Layout is exactly as declared.
  Use `reserved` or `pad_to` for explicit padding.
- The solver tracks each field's alignment relative to the message base and
  records it on the `align` axis. Unaligned multi-byte access is permitted but
  flagged, because it faults on some targets and is slow on others.
- `[require_aligned]` on a field turns a misalignment into an error.
- `pad_to(n)` inserts explicit padding to the next multiple of `n`.
- `[align = n]` on a member pads to `n` first, from the struct that holds it. On
  an arm the pad is that arm's: radiotap's fields are written this way (26.889).

### 8.5 Arrays

Five forms, with sharply different capability consequences:

| Form | Size | Consequence |
|---|---|---|
| `T x[N]` | compile-time constant | fully static |
| `T x[expr]` | parse-time from a prior field | frame-relative static elements; everything after becomes dynamic |
| `T x[remaining]` | to end of enclosing frame | must be last in its frame |
| `T x[remaining] max N` | as above, but at most N elements | `Bounded`; a longer frame is refused (0059) |
| `T x[] until "D"` | ends where the terminator would be an element | sequential access only (8.6.3) |
| `T x[] while (cond)` | ends after the element failing `cond` | sequential access only (8.6.6) |

Element type must have a fixed size for indexed access to be O(1). If the
element size is dynamic, the array is sequential-access only and the compiler
says so.

**A run may be held in order.** `entry index[count] [ascending = digest]`
says each element's `digest` is above the one before -- so none appears
twice, which is what `ordering = ascending` asks of a `tlv` region's items
under its default (9.5) -- and `u32 offsets[n] [ascending]` says it of the
elements themselves. A byte key compares byte by byte, first byte first; an
integer key as the number its bytes say. A key of several members,
`[ascending = (capability, grantee)]`, compares them in turn, first
first: runs of bytes that follow one another in the element, which is one
byte key over their extent (fuzznet's manifest, 2026-11-24); a key whose
members are integers or have bytes between them is refused for now. `validate` refuses a run out of
order in all four backends and both walkers, the image carrying each run's
stride and key (26.988), and the dissector says so as expert info (26.989).
It holds a counted run
of elements of one size, the key at one place in each, which is the shape a
sorted index takes, and is refused with that reason on any other (26.985).

The last two rows read `T x[] until (cond)` here, marked OPEN and deferred to
phase 6, until long after phase 6 delivered them -- as two constructs rather
than one, and with `while` for the predicate because `until` had been given to
the terminator. A row nobody checks is a comment (section 0), and this one was
a comment claiming an open question that had been settled twice over.

### 8.6 Strings and bytes

There is no string type. Text is `u8 name[N]` with an optional
`[encoding = ascii | utf8]` attribute that is validated on parse if
strictness is enabled, and a `[nul_terminated]` flag. Length-prefixed text is
just a `u8[]` with a size expression. This avoids inventing string semantics
the underlying protocol may not have.

**Both attributes are implemented.** `[encoding = ascii | utf8]` is validated
by `validate`, strictly in the sense RFC 3629 requires -- an overlong form or
a surrogate half is refused, because either is a second spelling of a
character that already has one. An encoding situ cannot check is an error
rather than a silent nod, and the compiler refuses an encoding it does not
know by name.

**It is checked wherever the member has a span, which is everywhere.** A
fixed-width field is scanned from its offset for its declared count; a
delimited one is scanned over the content the scan found, not including the
delimiter. The second case was accepted and never checked for a long time,
because the gate asked whether situ can validate this *encoding* -- and
`ascii` always answers yes -- while what decided whether a check was emitted
was the *placement* (26.94). A rule enforced on one axis is silent on every
other, and the silence looks exactly like compliance.

**`[nul_terminated]` reads the declared size as the capacity.** The field is
its declared width whatever it holds, so nothing after it moves and `size(X)`
is unchanged; the content runs to the first zero byte. Two consequences follow
and both are stated rather than left to be found:

- The generated accessors gain `_len()`, the content length, bounded by the
  capacity. An unterminated field reports the whole width rather than reading
  past it -- a getter is not the place to discover a malformed field.
- `validate` refuses a field with no terminator in it. Without one, nobody
  knows where the content stops.
- The field is **`canonical = NonCanonical`**, because the bytes past the
  terminator do not affect the value and two buffers differing only there mean
  the same thing. The remedy the rule names is to zero the padding on write and
  require it on parse, which buys the single encoding back.

**`[chars = "..."]` names the bytes a run may hold (26.1099)**, which is
narrower than any encoding: a host is letters, digits and `.-:`, an HTTP
token is `tchar`, a DNS label is letters, digits and `-`. The class is a
set of byte values written as a regular expression's bracket without the
brackets -- characters, `a-z` ranges, a `-` literal at either end, the
string literal's escapes -- with no negation, since a class says what a
reader accepts. It goes on a run of `u8` (counted, sized, delimited or to
the end) that is a member of the struct itself, a transparent block
included, or an arm's member, named or default, which every reader checks
through its arm accessor only where that arm is selected (26.1105). One in
a sealed or coded region is refused: no reader has an accessor for it on
the struct's view. Every reader checks it against one 256-bit table
(`situc/chars.py`), the image carries that table as four constraint rows,
and the wire signature carries the class in one canonical spelling. The
dissector shows such a run and checks it no more than it checks an
encoding.

Delimiter-framed text is covered too, and has its own section below.

### 8.6.1 Delimited members

A member may end at a delimiter rather than at a length:

```situ
struct greeting {
	u8  magic[4];                       // binary, placed
	u8  version[] until "\r\n" max 16;  // text, scanned, capped
	u8  name[]    until "\0";           // text, scanned, unbounded
	u32 payload_len;                    // binary again -- but now behind a scan
	u8  payload[payload_len];
}
```

The delimiter is part of the member's extent and not part of its value, for
the reason `nul_terminated` counts its capacity: members partition their
struct's bytes exactly, and a delimiter nobody owned would be a hole.

**A scanned offset is not a dynamic one.** `Dynamic` is arithmetic over values
already read -- one addition, and it cannot fail. `Scanned` is a search:
linear in the distance to the delimiter, and the delimiter may not be there.
The map above reports `payload_len` as `offset=Scanned access=Sequential
address=Unstable` even though it is an ordinary big-endian `u32`, because that
is what putting it after text costs, and the remedy the blame chain names is
declaration order.

**`until D max N` bounds the scan.** With a cap the member is `Bounded` rather
than `Unbounded` and a missing delimiter is an error instead of a read to the
end of the buffer. Without one the member is also `effect = EffectOnRead`,
because the cost of a read then depends on the data rather than the schema --
which an embedded caller has to know before choosing the format.

**`[remaining] max N` bounds the FRAME, because such a run has no scan.**
Its length IS the remainder, so the cap cannot stop a read early -- it says
how long the frame may be, and a longer one is refused rather than read in
part (0059). The number counts ELEMENTS, as the brackets do, where
`until D max N` counts bytes, as a scan does: each spelling counts what its
own form counts. The two coincide for a `u8` run, which is why the
difference is written down here rather than left to be discovered.

**The content cannot contain the delimiter** -- structurally, not by a check.
The scan stops at the first occurrence, so a parsed member's content never
holds one, which is what makes the member `Canonical`. For HTTP that is what
defeats header injection on the read path: a value with a bare CR or LF cannot
be produced by parsing, because the scan would have stopped there.

What `validate` does check is the other half. A member whose delimiter is
absent ran to the end of the buffer rather than to its own end, and that frame
was cut short.

On the write path a delimited member is reached through its pointer, so
nothing situ generates can enforce anything; the header says so where the
covered-pointer note already says the rest.

Where a protocol genuinely admits the delimiter inside a field, say how it is
made inert -- `[quoted = "\""]` or `[escape = "\\"]`. Both relax the scan and
cost `canonical = NonCanonical`, because two byte sequences then encode one
value. Situ cannot tell which case a protocol is in; only the author knows
whether a comma inside a CSV field is possible, so this is stated rather than
inferred and the safe reading is the silent one.

Both relax several alternatives as well (26.955): `u8 field[] until "," |
"\r\n" [quoted = "\""]` is a CSV field, ending at whichever bare one comes
first, the quote's state carried past every alternative. A run of RECORDS
with several terminators keeps no quote's state between its elements, and
that combination is still refused.

### 8.6.2 Text-encoded numbers

A number may be written as digits rather than stored as bits:

```situ
struct message {
	u8       method[]  until " "     max 8;
	u8       target[]  until "\r\n"  max 256;
	decimal  u32       length until "\r\n" max 12;
	u8       body[length];
}
```

`decimal`, `hex` and `octal`, and the scalar beside them gives the value's
**domain, not its width**: "7" and "1234567" are the same kind of field at different
widths, so a text number has no width to declare. `u32` says which values are
representable, which is what the range check is written against.

**Two ways to say where the digits stop.** `until "\r\n"` for a delimited
number, and `[3]` for one of declared width -- SMTP's reply code and HTTP's
status are both exactly three digits with nothing after them, and requiring
`until` made those unwriteable. A signed number has only the first, for the
reason below.

**And a width whose digits may stop short: `[padded]`** (26.948, the
copyright holder's answer). ustar writes `mode[8]` as `0000644` and a NUL,
`chksum[8]` as six digits, a NUL and a space, and an unused `devmajor[8]` as
eight NULs. Under `octal u32 mode[8] [padded]` the digits stop at the first
NUL or space, every byte after them to the end of the width must be a NUL
or a space, a field with no terminator is all digits, and a field that is
all padding is zero, which is how every tar reader takes GNU tar's empty
`devmajor`. The span is the width either way; only where the digits end
moves. A leading space is refused, as ustar's POSIX spelling has none.

It is opt-in, and only on an unsigned integer of a written width. cpio's
`newc` header writes every digit and SMTP's reply code is exactly three of
them -- `25 ` is not a reply code -- so loosening every fixed width would
have accepted malformed messages in two formats to admit one. A delimited
number's digits already stop at its delimiter, and a sign or a point would
need the padding threaded through a grammar ustar does not have.

The forms differ on canonicity, in the direction that surprises. A
fixed-width field is `Canonical`: `007` is the only spelling of seven in
three digits, because `7` alone does not fit and the parse refuses a space,
so the padding is forced rather than optional. Its case is not forced: a
hexadecimal width reads `ff`, `FF` and `fF` as one value in every reader,
so above radix ten it is `NonCanonical` unless `[hex_case]` fixes the case
or no value needs a digit past nine (26.1166; cpio's map said otherwise
until then). A delimited number is
`NonCanonical` unless `[minimal]` says otherwise, and a `[padded]` one is
`NonCanonical` outright -- `0000644` and a NUL, `644` and five NULs and
`00000644` are one value -- which is also why it has no owned form, whose
decode then encode is byte-exact.

A width is digits, not elements. `decimal u16 code[3]` is three bytes:
everywhere else `[n]` counts elements of the declared type, and here the type
is the value's domain rather than its storage. And the range checked is the
*field's* -- three digits hold 0..999 whatever `u16` would allow, so a check
written against the type would accept a value the field cannot represent.

**The getter takes an out-parameter and returns an error.** Every other scalar
getter returns the value, because every other conversion is total -- a byte
swap has an answer for any bit pattern. A decimal parse does not, and a getter
that returned 0 for `12x4` would be handing back a number nobody wrote. That
difference is the whole of `repr = TextConverted`, and it shows up in the
signature rather than in a comment.

Refused, each for a reason a protocol cares about: an empty run, because no
digits is not the number zero; a byte that is not a digit in that base,
including a trailing space; and a value outside the declared type. `validate`
refuses all three, so a frame that parses has a number in it.

**A text number gets no setter.** Writing 4096 where 12 was takes two more
digits than the field holds, so the write moves everything after it -- a
re-encode of the frame rather than a store.

**A length written in digits still drives an array.** `body[length]` works,
and the offset arithmetic that depends on it reads a non-failing helper rather
than the fallible getter: an offset function returning an error would make
every accessor downstream of it fallible, and the shape of this API is that
the checks happen once and the reads trust them. `validate` is that check.

**A text number is `NonCanonical` unless it says otherwise.** `007` and `7`
are one value written two ways, and above base ten so are `FF` and `ff`. That
is exactly what the `canonical` axis reports, and it is the axis decision 0020
argued has more to say about text than about binary -- so a text construct
that did not use it would be the argument left unmade.

`[minimal]` refuses a leading zero and an upper-case hex digit on parse, which
buys one spelling per value back and makes the field `Canonical`. It is the
same word `varint_type` already uses for the same reason. Refusing them
unasked would reject valid data, because most formats do permit `007`, so the
loose reading is the default and the map says what it costs.

**The choice is the schema's, and holds on every form** (the holder,
through fuzznet, inbox 20261123T1050Z: "Shouldn't this be programmable
in situ?"). Without `[minimal]`, a delimited, a `[remaining]`, a
fixed-width, a hexadecimal and a signed number each accept `007`; with
it each refuses, and hexadecimal refuses `FF` too. `+7` and `-0` are
refused either way. All four backends, held by hand-worked verdicts in
`test_a_text_number_spelling_is_the_schemas.py`. What is not yet the
schema's: `[minimal]` ties two rules together (no leading zero, lower
case), and the sign's two refusals are fixed -- 26.1166 takes them
apart.

**A signed text number is one optional `-` and then digits**, and that is the
whole of the grammar. `decimal i32 offset until ","` reads `-42`; `+42` and
`-0` are refused, each being a second spelling of a value that already has
one, which is the rule `[minimal]` states about leading zeros applied to the
sign.

It is **delimited only**. `decimal i32 n[6]` is refused, because a sign costs
a byte and the two facts cannot both hold: with the sign always written, `+5`
and `5` spell one value; with it written only for negatives, the field is not
a fixed width. situ refuses rather than choosing, since either choice is a
canonicality the schema did not state. That is also why the signed form's
range is the *type's* own rather than a digit count's -- there is no digit
count.

~~Fractional text formats are still refused. A point and an exponent are a
grammar rather than a number, which is the same line drawn below.~~ They
are `scaled`, since 0056, and that sentence was the reason it had to
disagree with: the integer form above already carries an optional sign and
a run of digits, so alternation and repetition cannot be what separates
them. What does is the value -- digits map onto an integer exactly and onto
a float only with correct rounding -- so `scaled i64 v until ","` reads an
EXACT decimal and reports a significand and a power of ten. See 26.332.

```situ
scaled i64  price  until ",";    // "12.5e3" is 125 and 2
```

A scaled number reads `007.5` unless it says `[leading_zeros = refused]`,
the one spelling rule it takes: a zero opening the integer part is then
all of it, which is JSON's grammar (26.1205). It stays `NonCanonical`,
since `10` and `1e1` survive the rule.

### 8.6.3 Runs of records

An array of structs may end at a terminator rather than at a count:

```situ
struct field {
	u8  name[]  until ": ";
	u8  value[] until "\r\n";
}

struct block {
	field  fields[] until "\r\n";
	u8     body[remaining];
}
```

**The terminator ends the run, not the content.** This is the one place the
two spellings of `until` mean different things, and confusing them is silent:
for a byte array the delimiter is looked for anywhere, and for a run it is a
terminator only where an element would otherwise start. A CRLF inside the
first header line belongs to that line. Treating a run as a byte array found
that CRLF and stopped there, reporting one field where there were three.

The terminator belongs to the run's extent, as a delimiter belongs to the
member it ends, so `body` starts past the blank line rather than on it.

**A frame that stops first cut the run short**, as it cuts a delimited member, and
`until "D" | end` is how a schema says the frame may end it instead (26.926). The walk
answers, and not the last bytes: an element may end in the terminator's byte.

**Walked, not indexed.** A view is a value and situ never allocates, so there
is nowhere to keep a table of offsets; `access = Sequential` says so and
`indexed` is the construct for a caller who needs O(1). The element type gets
a generated `_extent`, because the next element starts where this one ends and
for a struct whose own members are delimited that is not a constant.

**Every walk is bounded twice.** By the view's limit, and by refusing to
advance on a zero-extent element -- which is not theoretical, since a record
whose members are all delimited and all empty occupies no bytes, and a walk
that took it would not terminate on input somebody chose.

Where the element has no extent situ can compute -- a `[remaining]` member
inside it consumes whatever view it is given, so a second element has nowhere
to begin -- no accessors are emitted and the header says why.

A count counts elements, so a length in BYTES over records needs a frame.
`[holds]` puts one on a run of bytes:

```situ
struct extension      { u16 kind; u16 length; u8 data[length]; }
struct extension_list { extension all[remaining]; }
struct hello          { u16 total; u8 exts[total] [holds = extension_list]; }
struct guarded        { u8 body[remaining] [holds = extension_list]; u32 crc; }
```

To its parent the member is a run of bytes, measured as one. The held struct
sees exactly those bytes, `validate` descends into it, and each backend gives
a `<member>_view`. See `doc/decision/26.898-a-run-of-bytes-holds-a-struct.md`.

### 8.6.4 Optional whitespace, and tokens compared without case

Two attributes on a delimited member, both saying the same kind of thing: the
bytes carry less information than they appear to.

```situ
struct header {
	u8  name[]  until ":"    [case_insensitive];
	u8  value[] until "\r\n" [trim];
}
```

**`[trim]` separates framing from value.** The whitespace at either end is
still the member's bytes -- members partition their struct exactly, and the
span is unchanged, so nothing after it moves. What changes is the value those
bytes carry. `Content-Length:  5` and `Content-Length:5` are one message
written two ways, which is `canonical = NonCanonical`, and the accessor hands
back `5` for both.

Space and horizontal tab, and nothing else. Not what a locale calls
whitespace, which includes CR and LF -- delimiters in every protocol this is
for, so trimming them would eat the framing. This is HTTP's OWS.

**`[case_insensitive]` says two spellings are one token.** Also
`NonCanonical`, for the same reason: `Content-Length` and `content-length`
carry the same meaning, so the bytes do not follow from it.

**Both generate the comparison, and only the schema decides how.** Every
delimited byte run gets an `_eq`, because "is this field `Content-Length`" is
the question a caller of a text format actually asks; what
`[case_insensitive]` changes is whether ASCII case is folded. Leaving it to
the caller means leaving them to decide something the schema has already
decided -- and to reach for `strncmp` against a literal, which makes a prefix
a match. The generated comparison checks the length first.

ASCII case, and only ASCII. `tolower` is locale dependent -- in a Turkish
locale it maps `I` to a dotless form, so a header name would stop matching
itself -- and Python's `str.lower` is Unicode. A protocol token is ASCII by
definition and the fold is exactly `A`-`Z`.

The two compose with 8.6.2: `decimal u32 n until "\r\n" [trim]` accepts
` 5`, and adding `[minimal]` still refuses `007`.

### 8.6.5 A region that is both delimited and coded

`coded body(dot_stuffing) until "\r\n.\r\n" { ... }`: the extent is found by
scanning, and the bytes found are the transform's output.

**Scan first, decode second, and the order is the protocol's rather than a
convenience.** SMTP's dot-stuffing exists to protect its own terminator: a
body line consisting of one dot is sent as two, so `CRLF . CRLF` is
unambiguous in the encoded bytes and would not be in the decoded ones. A
decoder running first would have to know where to stop, which is what the
scan is for.

The extent comes from the delimiter and not from the codec's expansion. Those
answer different questions -- the expansion says how much the transform could
grow the interior to, and the delimiter says where the encoded bytes actually
stop -- and only the second is on the wire.

Such a region gets the scan accessors and no token comparison. `_eq` over a
transform's output would compare stuffed text, or ciphertext, against a
literal somebody wrote in the clear; the header says instead that the pointer
is the encoded form and the decode is the caller's.

What stays out is a grammar: alternation, repetition and rule references.
A parse tree has no offsets to be static about, and the capability map would
have nothing to say about one. See
`doc/decision/0020-delimited-data.md`.

### 8.6.6 A run that ends on a condition

`T x[] while (cond)`: the run ends **after** the element for which `cond` is
false.

```situ
struct ext_header {
	next_header  next;
	u8           hdr_ext_len;
	u8           data[(hdr_ext_len + 1) * 8 - 2];
}

ext_header chain[] while (next == 0 || next == 43 || next == 44
                          || next == 60) max 8;
```

**The difference from `until` is the quantifier, and it is the whole of it.**
`until` asks about the position *before* each element: is the terminator
standing where an element would start. `while` asks about the element just
read. Neither expresses the other, and two real protocols wanted the second:
an IPv6 extension chain ends after the header naming an upper-layer protocol,
and SMTP's multiline reply ends after the line whose separator is a space.

That pair is why the construct exists. SMTP asked first and was left
unwritten, with the schema saying so, because one protocol is not evidence
that a construct is general -- 26.23 records the wait and what ended it.

**The condition reads the element's own fields and nothing else.** Not the
enclosing struct's: its later members are placed after the run, so asking
about one would be circular, and its earlier members are a temptation worth
refusing, because a condition mixing both scopes reads as though it were
evaluated once and it is evaluated per element.

**A frame that stops first cut the run short**, and `| end` says it may stop one:
netlink's attributes run to the end of their message, where an IPv6 chain may not.
`max N` ends a run as well (26.927).

**A `while` run is never empty.** The first element is parsed before the
condition is evaluated. Whether the run is there at all is a different
question and `variant` is what asks it.

**`max N` bounds the walk**, and for a chain it should. RFC 8200 sets no limit
on the number of extension headers, and a receiver that walks an unbounded
chain on attacker-chosen input is the denial of service that RFC's own
security section warns about. The cap is a deployment decision and the schema
is the right place to record it.

The run is `access = Sequential`: how many elements there are is neither in
the schema nor stated in the data, so element N is reached by reading the N-1
before it. A count field ahead of the run would make it `Random`, at the cost
of a number the format has to carry and keep true.

### 8.7 Enums

- Backing type mandatory: `enum E : u8 { ... }`.
- `default = error` (reject unknown values on parse) or `default = pass`
  (accept and preserve). Default is `error`, deliberately: see 14.5.

  **Enforced in every backend**, which it was not until three of them existed
  to be compared. C, C++ and Rust each emit an `is_known` predicate over
  the declared members and call it from `validate`, so a field declared to
  admit seven protocol numbers no longer accepts all 256. Python emits no
  predicate: it imports `known_enum` from the runtime and `validate` calls
  it -- the same rule reached through a shared helper rather than a
  generated one. `default = pass` still emits the predicate in the three
  that generate one, because a caller may want to ask, and does not call it -- a schema
  that opts out of the rule is not second-guessed.

  It had been a comment in the generated C since phase 4. The Python backend is
  what surfaced it: writing a third implementation of the same schema meant
  comparing three answers, and this was the one place they differed for a
  reason that was nobody's intent.
- Exhaustiveness of a `variant switch` over an enum is checked. A missing case
  without a `default` arm is an error.

### 8.8 Reserved

`reserved` is a first-class declaration, not an annotation on an unnamed field:

```situ
reserved u3  [must_be_zero];
reserved u12 [preserve];
reserved u8  [unknown];
```

Semantics on parse:

- `must_be_zero` / `must_be_one`: validated; violation is a parse error under
  strict policy. This is malleability control, not pedantry.
- `preserve`: read and carried through unchanged on rewrite; excluded from
  canonical comparison.
- `unknown`: not validated, not preserved. Sets `canonical = NonCanonical` on
  the enclosing struct, and the compiler warns.

Default when unspecified is `must_be_zero`.

---

## 9. Structural constructs

### 9.1 struct

The default container. Members laid out in declaration order with no implicit
padding. Structs nest. A nested struct is a **frame** if any member of it has a
dynamic size (Section 12.2).

### 9.2 positional

`positional { ... }` is the default and the keyword is normally redundant. It
exists so that mixed-paradigm structs read symmetrically:

```situ
struct Msg {
    positional { u16 a; u16 b; }
    indexed(...) { ... }
    tlv opts (...);
}
```

Enforcement: inside a `positional` block, any construct that would introduce a
dynamic offset is an error. This makes the block a locally-checked staticness
guarantee, which is useful as a design tool -- wrap the part you want to keep
static and the compiler defends it.

### 9.3 indexed

An offset table followed by elements, FlatBuffers style:

```situ
indexed(offset_type = u16, count = hdr.n, base = table_start) {
    record entries[];
}
```

Capabilities: O(1) random access to elements (one indirection), elements need
not be fixed-size, element mutation is in-place if the element itself is fixed
size and same-size, insertion is not supported (offsets would shift).

**`base` says what an offset is measured from**, and defaults to the region:

| written | measured from |
|---|---|
| nothing, or `base = region` | the start of the region -- the table's first byte |
| `base = message` | the start of the message, as `at expr` means it (9.8) |
| `base = <member>` | the start of that member, declared before the region |

It had been written here as `base = table_start` since before there was a
parser for it, and the parser never read the argument at all -- which went
unnoticed because no backend walked the table, so nothing needed to know where
an offset pointed. Real formats disagree about the answer: a FlatBuffers vtable
measures from the table, a TIFF IFD and a ZIP central directory from the start
of the file, and TrueType's `loca` from the start of a different table. Situ
describes formats it did not design, so all four have to be sayable.

Which one is silent is invariant 9's rule rather than a preference. An offset
measured from the region cannot name a byte outside it, so the region's own
extent bounds it and a malformed table is caught by the check that is there
anyway; the other two can name anything in the message. The safe option is
silent and the unsafe option is loud. See
`doc/decision/0024-index-offset-base.md`.

A member named by `base` must be declared before the region -- the rule a size
expression follows, and for the same reason: the base has to be readable when
the table is walked. Naming a later member, or one that is not there, is an
error listing what is in scope.

**The table is walked.** C emits, per region, a count, the offset entry N
holds, and a view over the element it reaches. Three things fell out of
building it:

1. **An entry has a byte order and the placement did not record one.** The
   solver set `endian = None` on an indexed region, so a backend reading an
   entry had nothing to ask and took its default -- which reads a big-endian
   table little end first and hands back a plausible offset into real bytes.
   The region's scope decides it, as it does for every other scalar.
2. **An element that is not fixed-size has to be measured.** Which is the
   construct's whole purpose, so it is the case that matters: the extent is in
   the element's own bytes, so the sequence is to take the largest view the
   region allows, ask the element how long it is, and narrow to that. Handing
   back the provisional view would give the caller the rest of the region and
   call it an element.
3. **The gate on emitting an extent function at all** knew about runs and
   nested members and not about this. An indexed region asked for an extent
   that was never emitted, and reported that it could not compute one -- a
   declared gap that was not a real one, which is invariant 12's failure mode
   arriving from the other direction. All four backends had their own copy of
   that gate and all four were wrong the same way, which is invariant 13
   again: `traverse.classify` says what kind of member a placement is, and the
   four lists of what needs an element's extent were four places to forget.

**One walk, four shapes**, as with the tlv walk and for the same reasons:

| | element handed back as | offsets from the message |
|---|---|---|
| C | a `situ_view_t` out-parameter | the accessor takes the message too |
| C++ | the element's own class, out-parameter | the same, via `::at` |
| Rust | `Result<Element<'_>>` | not emitted -- a struct borrows the frame it was framed against, not the buffer |
| Python | the element's class, returned | anchored at the buffer rather than the view |

Rust is the one that refuses, and the refusal is the borrow checker being
honest rather than a gap: an element reached from the message outlives the
region's slice, so handing one back from `&self` would be claiming a lifetime
this view does not have.

`base` outside the region also weakens the region's addressing, which the
propagation table now records: `address := Unstable` where an offset can name
any byte in the message, because nothing about the region says an element is
inside it. That is section 9.8's argument for `at expr`, and an index table is
the same shape with a table in front of it.

**The worked example is `example/sqlite`**, and finding one took longer than
building the construct. Bare offset tables are rare: the common shape in the
wild is a table of *records* -- an offset and a length side by side -- which is
an array of structs and not this. A SQLite b-tree page is the real thing. Its
cell pointer array is `cell_count` two-byte offsets measured from the start of
the page, and the pointers are in key order while the cells fill the page
backwards, so element N is nowhere an array could have put it. The vectors come
from sqlite3.

It also settled `base`. The page's offsets are measured from the page, which is
a *member* of the frame rather than the message, and that distinction turned
out to matter: an offset measured from a member is still bounded by the frame,
so the check at the frame boundary still covers it. The propagation row now
weakens `address` for the message base alone. It had been written for both,
which was true of the dangerous one and pessimistic about the other.

**What the example asked for, and got.** It landed with elements of `u8
cells[]` rather than a `cell` struct, and that was not a modelling choice. A
SQLite table leaf cell is `varint payload_size; varint rowid; u8
payload[payload_size]`, and situ could not describe it for two independent
reasons, neither of them about `indexed`:

1. A SQLite varint is big-endian base-128, up to nine bytes, the ninth
   contributing eight bits rather than seven. `varint_type` has one encoding
   and it is `leb128`, which is the other byte order. Declaring it `leb128`
   would be a lie about the wire.
2. **A varint field has no accessor in any backend, and nothing may be sized by
   one.** `u8 payload[payload_size]` is refused with "no fields are in scope at
   this point": a varint member does not enter the field scope at all. The C
   backend's note has said "varint decoding is not generated yet" since phase
   4, and nothing on this page recorded it.

That second one is the larger finding, and it was not on this list. Section 9.7
argues describing protobuf is impossible without varints; situ has them as a
type the lattice reasons about correctly, and no backend can read one. The tlv
walk (9.5) reads a varint to *size* an item and hands the caller an offset and
a length, never a value -- which is why the gap survived the construct that
looks most like it would have found it.

Both are closed in all four backends, so the cell is a struct and `cells_at`
hands one back.
The example's test walks a page sqlite3 wrote through to the strings in its
rows, and a separate case checks the nine-byte varint against rowids sqlite3
produced for 2^56-1 and 2^60-1 -- the boundary where this encoding stops
agreeing with every other base-128.

Building that turned up two more things neither of which was about varints.
`gen-fuzz` declared `uint8_t buf[SITU_X_SIZE_MAX]` for a struct whose maximum
is 2^64-1 bytes, which is a constant too large for its type before it is an
allocation nobody can make; it caps at the same 4096 an unbounded struct gets.
And C emitted structs in the solver's insertion order, on the argument that the
solver resolves dependencies before their dependents -- true of containment,
false of an `indexed` element, whose type the region's extent does not depend
on. The first schema declaring its element after its container produced a
header that called an `extent` defined below it.

That ordering is `traverse.containment_order` now, which C++ and Python had a
copy of each and C had none. Both copies walked own members only, so a
variant's arm types came out in the right place *by alphabet* -- `sorted` roots
happened to put `A` and `B` before `S` -- and would not have for a schema
naming them the other way round.

### 9.4 opaque

A region with a size but no interior schema:

```situ
opaque ciphertext [hdr.length];
```

Capabilities: treat-as-bytes, whole-region replace if same size, no interior
access. Deliberately collapses structural capability in exchange for
flexibility. An opaque region can later gain structure via a stage transition
(Section 12.1) -- this is how sealed payloads work.

### 9.5 tlv

A schema-free region of tag-length-value items:

```situ
tlv options (
    tag_type    = u8,
    length_type = u8,
    known       = { 0x01 : Mtu, 0x02 : Window },
    unknown     = error          // or `skip`, or `preserve`
);
```

Capabilities: sequential iteration, append if slack exists, lookup by tag is
O(n), no stable addressing of contained items across any mutation, item
mutation in place only if same size, and one item written from its parts
into a caller's buffer, the tag's encoder derived from `tag_decode`
(26.1255).

`unknown = preserve` sets `canonical = NonCanonical`. Default is `error`.

The simple form above is insufficient for real TLV formats, where the tag is a
composite value and the value's extent depends on part of it. The general form:

```situ
tlv options (
    tag_type       = leb128,
    tag_decode     = { field = tag >> 3, wire = tag & 0x7 },
    value_size     = switch (wire) {
        case 0: self_delimiting,        // the value encodes its own extent
        case 1: 8,
        case 2: prefixed(leb128),       // varint length, then bytes
        case 5: 4,
        default: error,
    },
    duplicate_tags = error,             // or `allowed` for repeated fields
    known          = { ... },
    unknown        = error
);
```

`self_delimiting` is only legal for value types that carry their own extent
(varints, nul-terminated byte runs). Everything else must be sized by a literal,
a `prefixed(...)` form, or an expression.

**The expression form is over the tag's own decoded parts**, which is CoAP's
option header -- a four-bit delta and a four-bit length in one byte:

```situ
tlv options (
    tag_type     = u8,
    tag_decode   = { delta = tag >> 4, length = tag & 0x0F },
    tag_identity = delta,
    value_size   = switch (delta) { default: length },
);
```

The parts are the only names in scope, and that is the same rule the
dispatch's selector follows: they are computed from the tag just read and
decide where the value ends, so a size naming a member would be naming
something the item has not reached. A literal is the degenerate case and
stays one -- `4` and `2 * 2` fold to a count, and only an expression that
names a part is the fifth rule.

**A value may be carried from one item to the next**, which is what CoAP's
option NUMBER is: the running sum of every delta ahead of it.

```situ
tlv options (
    tag_type     = u8,
    tag_decode   = { delta = tag >> 4, length = tag & 0x0F },
    tag_running  = { number = previous + delta },
    tag_identity = number,
    value_size   = switch (delta) { default: length },
);
```

`previous` is that value for the item before, and zero before the first --
scoped to the definition it appears in, so two accumulators cannot mean each
other's and nothing has to be said about the order they are evaluated in. In
scope beside it are the tag's decoded parts and nothing else: not the raw
tag, which the decode is for; not another accumulator, for the ordering
question that would open; and nothing read later, which is the rule
`tag_decode` is already held to.

**A carried value may be the identity and may not size a value.** The parts
are bounded by the tag's width and a sum over a region's worth of them is
bounded by the item count, so an extent computed from one would have no
bound the solver could carry. `tag_identity` is what it is for: a `known`
key then matches the number rather than the delta, and the four backends
take the carried value as a parameter to `read` -- which is what says an
item reached by offset alone cannot have a number.

**And a single part stops being the identity by inference once a value is
carried.** 0023 infers the identity from a lone decoded part, which is right
while the tag is the only source of one; a region that also carries a number
has two candidates that rule cannot tell apart, and keying a lookup on the
delta finds an item whose number is something else. It is refused where a
`known` map makes the choice decide what an accessor finds.

**The state situ carries is no longer only inside codecs.** 26.142's
sentence -- "situ carries state inside codecs and nowhere in the layout" --
named the boundary that made 8b10b and CoAP look like one question. A
`shift_register` holds a register and `stuffing` with `unit = stream` holds
line position; this is the first thing in the layout that holds anything,
and it holds exactly one value per name per region.

**A scalar tag type is read as that scalar.** `tag_type = u8` is one byte
read as a byte and `tag_type = u16` two in the region's byte order; a
declared `varint_type` is read by its own encoding. The width came from a
varint declaration alone until 26.664, so a scalar fell back to a 64-bit
leb128 and a tag at or above `0x80` consumed the byte after it -- which is
every CoAP option delta of 8 or more. A `tag_type` that names neither a
declared varint nor a scalar is refused, where it used to take the same
silent fallback.

**It was specified before any code existed and implemented 26.663.** The
sentence above has said "or an expression" since the scaffolding commit of
2026-07-26, and the four forms the parser knew were a literal,
`self_delimiting`, `prefixed(T)` and `error`. So a CoAP option was
inexpressible for a reason 26.142 recorded as a language question and this
document had already answered: *the document wins over the code*, which
made implementing it the only available reading rather than a decision
anybody had to take.

`duplicate_tags = allowed` sets `canonical := NonCanonical`, because the same
content then has multiple valid encodings -- and an order does not change
that, since `ordering = ascending` fixes items of different identities and
not the order among equal ones (26.741).

`ordering = ascending` is the one ordering rule: each item's identity, the
part `tag_identity` names or the raw tag, is no lower than the one before.
`validate` refuses an item that descends, in all four backends; the walkers
decline the region, the image carrying no identity program. It clears
`tlv-unordered-items`. Until 26.741 the argument was accepted with any value
and its presence alone lifted the region to Canonical, with no order defined
and none checked.

**The item grammar is structure, and is checked.** `tag_decode`, `value_size`
and `known` are what a walk over the region would have to follow, and for a
long time all three were kept as the verbatim source text of their arguments,
"interpreted by the pass that needs them". No such pass existed. The only thing
ever read out of a `value_size` dispatch was its `case` labels -- scanned for by
a function that skipped the bodies it was walking past, because which wire types
a region accepts is a canonicality question and nothing else asked anything.

So a region could declare `switch (wire)` while decoding no `wire`, name a tag
whose wire type the dispatch rejects, or size a value at zero bytes, and all
three parsed. Each is now refused where it is written:

| refused | because |
|---|---|
| a dispatch selecting on a part `tag_decode` does not produce | nothing to select on |
| a tag part reading anything but `tag` | nothing else has been read yet |
| a `known` tag whose wire type the dispatch rejects | an accessor that could never read |
| two arms for one wire type | two answers for where the value ends |
| a value sized at zero bytes | a walk over them does not advance |
| `prefixed(T)` for a `T` that is not a type | no length to read |

The grammar for all of it is in section 7, and `situc dump-ast` prints what
situ made of a dispatch rather than leaving a reader to re-read the schema.

Which decoded part a `known` key matches is declared with `tag_identity`, and
required exactly where more than one answer is possible -- see
`doc/decision/0023-tlv-tag-identity.md`. Every candidate yields a walk that
runs and returns *an* item, so a guess here is wrong in the way invariant 9
exists to refuse: undetectably.

**The walk is generated, and the runtime holds no format.** C emits, per
region, a cursor over one item (`first`, `next`, `count`), a `find` keyed on
the identity part, and one accessor per named tag. The tag decode appears as
the schema wrote it -- `(uint32_t)(tag >> 3)` -- and each wire type is sized by
the arm that sizes it, `default: error` becoming `SITU_ERR_CONSTRAINT` because
a wire type the schema refuses has no extent to guess at.

It went the other way round for a long time, and that is the more useful half
of this section. `runtime/c/situ.h` carried a `situ_tlv_iter_t` with `tag >> 3`,
`tag & 0x7` and protobuf's four wire types written into it: a description of
one format, in the runtime, beside the schema language whose purpose is to
describe formats. Generated code never called it. Its only caller was
`test/generated/test_protobuf.c`, which hand-wrote a dispatch over field
numbers it `#define`d itself -- numbers the `known` map already declares.

Three descriptions of the protobuf wire format in one tree, and the schema's
was the one nobody read. The runtime cursor is gone, the test walks the
generated accessors, and what stays in `situ.h` is what the walk is built out
of: a varint read and the bounds-checked view operations. A runtime that knows
a wire type is a runtime that will disagree with a schema eventually.

**One walk, four shapes.** All four backends emit it, and as with the second
accessor family (26.30) what each emits is its own language's answer:

| | the item | iteration |
|---|---|---|
| C | a `struct` the caller declares | `first`/`next` on a cursor |
| C++ | the same, nested in the view class | the same, `err` returned |
| Rust | a module-scope struct; `_value` hands back a `&[u8]` | `Result<Item>`, returned rather than filled in |
| Python | a `__slots__` class | `first`/`next`, **and** a generator |

Rust returns the item because a cursor is a value there and an out-parameter
would be C's shape wearing Rust's syntax; it can also hand back the value as a
borrowed slice, which is the one thing the other three cannot say. Python
carries both protocols on purpose: `for item in msg.fields()` is what a Python
caller reaches for, and the cursor pair is what makes the four comparable.

Two things the port found. The Rust walk derived an item's start by
subtracting the tag's width, which is wrong for a length-prefixed value --
`used` is shadowed inside the dispatch arms and the cursor has already moved
past the prefix. It is asserted now, in all four, that `at` is where the item
starts and not where its value does. And the Python item was a `@dataclass`,
which resolves its annotations through `sys.modules[cls.__module__]` under
`from __future__ import annotations`: a module loaded by `exec_module` on a
spec -- which is how the example suite loads them -- raised on the class body.
Generated code should not care how it was imported.

The varint read had to be added to the Rust and Python runtimes, neither of
which had one. That is the correct direction for this file: a primitive, not a
format.

### 9.6 variant

Discriminated union selected by an expression over an already-parsed field:

```situ
variant body switch (hdr.type) {
    case msg_type.hello: Hello hello;
    case msg_type.data:  Data  data;
    case msg_type.close: Close close;
    default: error;
}
```

The discriminant must be parsed strictly before the variant in layout order;
forward references are an error. Size of the variant is the size of the
selected arm, so unless all arms are the same size the variant makes everything
after it dynamic -- which the advisor will point out, along with the padding
cost of equalizing them.

**A variant may state its size**: `variant body[length] switch (kind)` is
`length` bytes whichever arm is there -- the Remaining Length of MQTT 3.1.1, 2.2.3.
Each arm is read within those bytes, so a `remaining` inside one ends where
the variant does, and a message can be framed by the length alone. An arm
shorter than the size leaves the rest unread, as `[holds]` does (26.898). See
`doc/decision/26.1040-a-variant-states-its-size.md`.

**Or the frame's length selects the arm**: `variant tail switch
(remaining)` reads the bytes from the variant to the frame's end, for a
format whose length is the only thing that says which shape follows --
NTP's authenticator (none, MD5 or SHA-1 by the datagram's length), a
record one member longer since a later version. A `case N` arm is exactly
N bytes, a default arm is no case's size, and the variant ends the frame;
each is refused otherwise. See
`doc/decision/26.1125-the-frames-length-selects-an-arm.md`.

Dynamic is not unknown. The size of the selected arm is a switch on the
discriminant, and generated code evaluates it (11.6), so a variant can sit
inside a struct something walks a run of. An `opaque` default arm is the one
shape that cannot: it swallows whatever is left.

`default: error` is a parse-time rejection, not documentation. An unrecognised
discriminant fails `validate` with the "unknown version or variant
discriminant" error, in every backend. Stating this because it was true of the
specification and of nothing else for a long time -- see 11.6.

**The arms' members have accessors, and each asks the discriminant first.** A
variant has none of its own -- there is no one thing to hand back -- and for a
long time that meant its contents were unreachable: situ could measure a
variant and reject a bad discriminant, and a caller could not read the arm
that was there. The members are the enclosing struct's to emit, an arm not
being a type, and each is guarded:

```c
situ_err_t situ_label_body_text_ptr(situ_view_t view,
                                    const uint8_t **out, uint32_t *len);
/* SITU_ERR_VERSION unless `form` selects this arm. */
```

All four backends emit them, each refusing in its own way -- an `err` in C and
C++, a `VersionError` in Python, an `Err(Error::Version)` in Rust -- and the
question "which arm is this member in" is `traverse.arm_of`, asked once rather
than answered four times.

The check is per access, and that is what the construct costs: which arm is
present is a fact about the message, and nothing about the frame records the
answer. Reading another arm's bytes stays inside the view -- the extent bounds
it -- so it is a wrong answer rather than a fault, which is the kind situ
refuses rather than the kind it cannot prevent.

A struct-typed arm -- `case msg_type.hello: Hello hello;`, which is this
section's own example and so the common shape -- gets a guarded sub-view over
it. Its own members belong to its type and are emitted there, which is what
makes the sub-view the whole of the work.

---

### 9.7 Describing protobuf

Situ must be able to describe the protobuf wire format. This is both a real
requirement and the best available conformance test for the language, because
protobuf is close to the worst case on every capability axis.

```situ
varint_type pb_varint {
    encoding = leb128;
    max_bits = 64;
    // no `minimal`: the protobuf wire format accepts non-minimal encodings
}

struct proto_message {
    tlv fields (
        tag_type       = pb_varint,
        tag_decode     = { field = tag >> 3, wire = tag & 0x7 },
        value_size     = switch (wire) {
            case 0: self_delimiting,
            case 1: 8,
            case 2: prefixed(pb_varint),
            case 5: 4,
            default: error,             // groups (3, 4) unsupported
        },
        duplicate_tags = allowed,       // repeated and last-wins scalars
        known = {
            1 : { name = user_id,  wire = 0, type = pb_varint },
            2 : { name = username, wire = 2, type = u8[] },
            3 : { name = score,    wire = 5, type = f32 },
        },
        unknown = preserve              // protobuf semantics
    );
}
```

The expected capability outcome, which the compiler must produce and explain:

```
proto_message           size=Unbounded  offset=AbsoluteStatic(0)
proto_message.fields    access=Sequential  address=Unstable  mutate=InPlaceSlack
proto_message.fields[*] offset=Dynamic
canonical = NonCanonical, five independent causes:
  - non-minimal varint encodings accepted (pb_varint has no `minimal`)
  - duplicate_tags = allowed
  - unknown = preserve
  - field order is unconstrained
  - packed and unpacked repeated encodings both legal
```

**This is the acceptance test.** `situc explain proto_message` must enumerate all
five causes with source locations. A schema language that can describe protobuf
and then tell you precisely why protobuf cannot be canonically encoded has
demonstrated that its capability reasoning is real rather than decorative.

What Situ does *not* reproduce yet: field-number-as-identity for schema
evolution (Section 19.1), and re-serialization that preserves unknown fields
in their original positions. These were written as deliberate exclusions; since
2026-10-29 they are gaps (Section 2). A Situ description of protobuf can parse
and report unknown fields; round-tripping them byte-identically requires
`unknown = preserve` plus an explicit ordering rule, and the compiler will say so.

### 9.8 A member the data positions

```situ
struct bmp {
    bitmap_file_header  hdr;
    bitmap_info_header  info;
    u8  pixels[info.image_size] at hdr.pixel_offset;
}
```

`at expr` places a member where a field says, measured from the start of the
*message*, rather than after the member before it. Three formats asked for it:
BMP's `pixel_offset`, TIFF's `ifd_offset`, and DNS name compression's pointer
-- which is worth noting because two of those are file formats and one is a
protocol, so the capability does not follow the file/protocol line and there is
no `target file` for it to hang off.

**Measured from the message, which is what its capability reads off.** An
`at` a field decides is `DataPlaced`. An `at` over constants, a schema written
as a datasheet reads -- `u32 board_id at 26` -- is `MessageStatic(0x1A)`
(26.667, 26.888), which is not the `AbsoluteStatic(0x1A)` of the same layout
padded out with `u8 gap[n]`: `at 26` is 26 bytes from the MESSAGE, a view
cannot resolve it, and every generated accessor takes the message and
bounds-checks on each call. The two numbers coincide only for a struct read at
message offset zero.

**It is a reference, not a member in the ordinary sense.** It joins no offset
chain: it contributes nothing to the enclosing struct's extent, and the member
declared after it sits where it would if the located member were not there. A
variable-length member makes everything after it `Dynamic`; this makes nothing
after it anything. That is the whole reason it is a separate construct rather
than an unusually-sized member.

**A word rather than `@`.** `@ expr` is `pin`, which asserts the offset the
solver computed and places nothing -- the opposite meaning. Overloading the
symbol would make the two indistinguishable at a glance, which is the mistake
decision 0006 exists to avoid.

**On the lattice** it is `offset := DataPlaced`, a value between `Dynamic` and
`Scanned`: reaching it is one read and an addition, so it is not a search, but
the number comes from the message rather than from what precedes it. And
`address := Unstable`, because writing one field moves bytes far away from it.

**The bounds check cannot be amortised.** Section 20.2 amortises at the frame
boundary, and that argument holds for offsets the frame is known to contain
(invariant 41). This one is a number the message chooses and may point
anywhere, so it is checked on every call. `offset = DataPlaced` in the map is
exactly the notice that it costs that.

**The accessor takes the message as well as the view.** `situ_view_t` is
`{ base, limit, generation }` and carries no message origin; only `situ_msg_t`
knows where offset zero is. So:

```c
situ_err_t situ_bmp_pixels_view(const situ_msg_t *msg, situ_view_t view,
                                situ_view_t *out);
```

The alternative was a fourth word in every view, growing the core type by half
for a construct few schemas use. Taking both is the honest signature: the view
reads the offset field, the message says where zero is.

**What it does not do is follow a pointer.** The DNS case needs the offset
resolved *and* the parser re-entered there with a cycle check and a budget,
which is control flow rather than layout (11.5). `at` gives a schema the first
half and says so.

## 10. Expression language

Used for array sizes, variant discriminants, offset pins, constraints, and
capability requirements. It must stay **total and decidable**; the layout
solver evaluates it symbolically.

Permitted:

- integer literals, `const` references
- references to previously-declared fields in the enclosing scope chain
- arithmetic: `+ - * / %` (integer), bitwise `& | ^ ~ << >>`
- comparison and boolean operators (in constraints only)
- `size(X)`, `offset(X)`, `count(X)`, `remaining` -- the bytes to the end of
  the enclosing frame from where it is read, so in a `when`, read from the
  struct's start, the frame's whole length: `when size(s) < remaining
  refuse ...` says something follows the message (26.980), `size(s)` being
  the struct's own extent where a `when` reads `s` -- which is what
  `struct s [fills_frame]` states without the author writing it (26.981)
- `min`, `max`, `align_up(x, n)`
- `popcount(x)`: the bits set in an unsigned value, for a presence bitmap
  counting what follows it (26.899)
- `sum(run)` in a size: the elements of a counted run of unsigned integers
  declared earlier, a table of lengths ahead of what it sizes (26.896). In
  a `when` it may also name a fixed-width text number, whose elements are
  its characters -- 8.6.2's width of digits -- so `sum(mode)` over `octal
  u32 mode[8]` adds eight bytes, which is what ustar's header checksum adds
  (26.949)

- in a `when`, `any(r in s.rules: pred)`, `all(...)`, `count(r in s.rules:
  pred)` and `count(s.rules)`: a rule over a run's elements, each asked
  over its own view, the run walked once; and `unique(r in s.rules:
  r.key)`, no two elements sharing a key, over a bounded run -- in the
  four backends, both walkers and the dissector (26.1170)
- in a `when`, `count(s.key)` of a run of bytes -- counted, sized or
  delimited, never a text number: its bytes with no terminator, where
  `size` counts one that is there (26.1171)

Forbidden, by construction:

- function calls, recursion, iteration other than `sum` and a `when`'s
  rules over a run, which a run's own count bounds
- forward references to fields later in layout order
- references to the *result* of a transform (see 13.2 -- this is the
  decidability boundary)
- floating point

Every expression carries a symbolic interval `[lo, hi]` derived from the
declared bounds of its inputs. This interval is what the solver uses to compute
worst-case sizes and to decide whether an offset is statically known. An
expression whose interval is a single point is a compile-time constant even if
it textually references a field -- for example `x[hdr.n]` where
`hdr.n [must_eq = 4]`.

---

## 11. The capability lattice

The core of the compiler. Each field and region carries a **capability vector**:
one value per axis. Axes are independent; each is a lattice with a defined
weakening order. Constructs weaken axes; nothing strengthens them.

### 11.1 Axes

| Axis | Domain (strongest to weakest) | Meaning |
|---|---|---|
| `size` | `Fixed(n)` > `Bounded(lo,hi)` > `Unbounded` | byte extent |
| `offset` | `AbsoluteStatic(n)` > `FrameStatic(n)` > `MessageStatic(n)` > `Dynamic` > `DataPlaced` > `Scanned` | position knowledge, and what it costs to get: `Dynamic` is arithmetic over values already read, `DataPlaced` is one read of an offset the message chose and so cannot be bounds-checked at the frame (9.8), `Scanned` is a search that can fail (8.6.1) |
| `access` | `Random` > `Sequential` | can reach element N directly |
| `mutate` | `InPlaceFixed` > `InPlaceSlack` > `Shifting` > `RewriteRequired` > `Immutable` | write cost |
| `address` | `Stable` > `FrameStable` > `Unstable` | can a pointer be held |
| `align` | `Aligned(n)` > `Unaligned` | relative to message base |
| `repr` | `MemoryIdentical` > `ValueConverted` > `TextConverted` > `ConditionallyConverted(f)` | is the value literally the bytes, and can the conversion fail: a byte swap is total, a decimal parse is not (8.6.2) |
| `atomic` | `AtomicWord` > `NonAtomic` | single-instruction access possible |
| `canonical` | `Canonical` > `CanonicalGiven(f)` > `NonCanonical` | exactly one valid encoding |
| `stage` | `CompileTime` < `ParseTime` < `TransformTime` < `VerifyGated` | when resolvable (later = more gated) |
| `auth` | `Uncovered` / `Covered(obligation)` | which obligations cover these bytes: a tag (14.2), or an invariant that derives a value from them (16.1) |
| `secrecy` | `Public` / `Secret` | affects generated API |
| `effect` | `Pure` > `EffectOnRead` / `EffectOnWrite` / `EffectBoth` | MMIO side effects, and an uncapped scan, whose read cost depends on the data (8.6.1) |

Notes on the less obvious ones:

- **`repr`**: a big-endian `u32` on a little-endian host is `ValueConverted`.
  The value is not the memory. This matters because "in-place mutation" of a
  converted field is a read-swap-write, not a store, and because a caller
  cannot take a pointer to the value. Most systems ignore this distinction;
  Situ makes it explicit. `ConditionallyConverted(f)` means the swap decision is
  a parse-time branch on field `f` (a byte-order marker, Section 8.3); the
  generated accessor carries the branch, and the branch is on a public,
  layout-irrelevant value so it is not a side channel.
- **`canonical`**: `CanonicalGiven(f)` means the format admits more than one
  encoding of a value, but exactly one given the value of field `f`. This is the
  correct classification for a byte-order-marked format. Consequence for
  signing, stated as a rule: **verify over received bytes, never over
  re-encoded bytes.** A writer is deterministic (it always emits host order plus
  the matching marker) even though the format is not, so distinguish
  `deterministic_writer(X)` from `canonical(X)` in requirements.
- **`atomic`**: bit fields are never atomic (read-modify-write of the
  containing byte). Multi-field updates are never atomic in v0. The system
  makes no atomicity promise it cannot keep.
- **`stage`** is the only axis that increases (gets later/more gated) rather
  than weakening; treat it uniformly as "monotone in the direction of less
  usable".
- **`auth`** is not ordered; it is a set-valued tag identity. Mutating bytes
  with `Covered(t)` marks tag `t` dirty (Section 14.2).

### 11.2 Vector ordering

Vector A is at least as strong as B if A is at least as strong as B on every
axis. This is a product lattice, so incomparable vectors exist and that is
fine -- the compiler never needs a total order, only meet (worst case) when
combining constructs.

Meet is computed pointwise. A struct's vector is the meet of its members' plus
whatever the struct construct itself imposes.

**Four axes are not the meet**, and `resolve._struct_vector` forces them after
meeting. `offset` and `align` go back to their strongest values, because a type
is not placed anywhere and a member's position says nothing about the type;
`size` takes the layout's own extent, which it knows directly; and `auth` is
not the meet at all.

**`auth` on any line -- member, region or struct -- names an obligation only if
that obligation covers EVERY byte the line is about.** One rule at every level,
settled with `fuzznet` across 26.519 and 26.522. An obligation never covers its
own bytes, because coverage means *writing these bytes leaves it stale* and a
checksum does not invalidate itself; that exemption is what keeps the rule from
emptying the axis, since a tag inside a struct never literally covers all of
it.

The meet is the other reading of the same relation and stays that way: inside
the lattice `auth` meets toward `Covered` and UNIONS its parameters, because
there the question is *writing these bytes stales which obligations*, and
mutating a byte covered by any of them stales all of them. A union is right
there and over-claims on a rendered line, which is the whole of the
distinction.

### 11.3 Propagation rules

These are normative. Implement them as a table, not as scattered conditionals
-- and the rows below are transcribed from `situc/propagate.py`, which is where
they run. `test_the_spec_table_matches_the_rows` fails if the two drift, which
is the only reason this list can be trusted: it was hand-maintained for a while
and fell about twenty rows behind, all of them things the compiler was already
doing.

The `Rule` column is the name that appears in a blame chain, so an `explain`
output can be read against this table directly.

**Scalars and bit packing**

| Rule | Construct | Effect |
|---|---|---|
| `non-native-endian-scalar` | a multi-byte scalar in a declared byte order | `repr := ValueConverted` |
| `endian-marker-scope` | a field whose byte order comes from an `endian_marker` | computed from the construct |
| `bit-field` | a bit-packed field | `repr := ValueConverted`, `atomic := NonAtomic`, `align := Unaligned` |
| `register-bit-field` | a bit-packed field in a register the bus reaches a word at a time | `repr := ValueConverted`, `atomic := NonAtomic`, `align := Unaligned` |
| `straddling-bit-field` | a bit field crossing a byte boundary | `atomic := NonAtomic` |
| `unaligned-multi-byte-scalar` | a multi-byte scalar not known to be on its boundary | `atomic := NonAtomic` |
| `odd-width-scalar` | a scalar whose width is not a machine word | `atomic := NonAtomic` |
| `aggregate-or-array` | a struct-typed field or an array | `atomic := NonAtomic` |
| `fixed-point` | a fixed-point field | `repr := ValueConverted` |
| `bcd` | a packed binary-coded decimal field | `repr := ValueConverted` |
| `varint` | a variable-length integer | `size := Bounded`, `mutate := InPlaceSlack`, `align := Unaligned`, `atomic := NonAtomic`, `repr := ValueConverted` |
| `non-minimal-varint` | a varint type without `minimal` | `canonical := NonCanonical` |
| `endian-native` | `endian native` | `canonical := NonCanonical` |

**Size and position**

| Rule | Construct | Effect |
|---|---|---|
| `bounded-size` | a member whose length comes from an earlier field | `size := Bounded`, `mutate := Shifting` |
| `unbounded-size` | a member with no upper bound on its length | computed from the construct |
| `data-placed` | a member the data positions, rather than the members before it | `offset := DataPlaced`, `address := Unstable` |
| `message-static` | a member at a constant offset from the message | `offset := MessageStatic` |
| `dynamic-predecessor` | a dynamically sized member earlier in the same frame | `offset := Dynamic`, `address := Unstable` |
| `coded-predecessor` | a coded region earlier in the same frame whose codec has no closed-form expansion | computed from the construct |
| `unwalked-arm-predecessor` | a variant earlier in the same frame with an arm holding a counted run of variable records | `mutate := Immutable`, `access := Sequential` |
| `frame-relative` | a member of a frame, addressed from the frame base | `offset := FrameStatic` |
| `dynamic-element-type` | an array whose element type is variable-sized | `access := Sequential` |
| `variant-unequal-arms` | a variant whose arms are not the same size | computed from the construct |

**Text protocols (8.6)**

| Rule | Construct | Effect |
|---|---|---|
| `delimited-member` | a member that ends at a delimiter | `mutate := Shifting` |
| `relaxed-delimiter` | a delimited member whose delimiter may occur in its content | `canonical := NonCanonical` |
| `unbounded-scan` | a delimited member with no cap on the scan | `effect := EffectOnRead` |
| `scanned-predecessor` | a member found by scanning for a delimiter earlier in the frame | `offset := Scanned`, `access := Sequential`, `address := Unstable` |
| `skipped-lead` | a member that begins after a run of whitespace | `offset := Scanned`, `access := Sequential`, `address := Unstable`, `effect := EffectOnRead` |
| `repeat-while` | a run that ends after the element failing a condition | `access := Sequential`, `mutate := Shifting` |
| `text-number` | a number written as digits rather than stored as bits | `repr := TextConverted` |
| `non-minimal-text-number` | a text number that accepts leading zeros | `canonical := NonCanonical` |
| `padded-text-number` | a fixed-width text number whose digits may stop short | `canonical := NonCanonical` |
| `trimmed-value` | a value with optional whitespace around it | `canonical := NonCanonical` |
| `case-insensitive-token` | a token compared without regard to case | `canonical := NonCanonical` |
| `nul-terminated` | a nul-terminated field | `canonical := NonCanonical` |

**Aggregates**

| Rule | Construct | Effect |
|---|---|---|
| `tlv` | a `tlv` region | `access := Sequential`, `address := Unstable`, `mutate := InPlaceSlack` |
| `tlv-unordered-items` | a `tlv` region with no ordering rule | `canonical := NonCanonical` |
| `tlv-non-minimal-tag` | a `tlv` region whose tag type accepts non-minimal encodings | `canonical := NonCanonical` |
| `tlv-packed-and-unpacked` | a `tlv` region accepting both packed and unpacked encodings of a repeated value | `canonical := NonCanonical` |
| `tlv-unknown-preserve` | a `tlv` region with `unknown = preserve` | `canonical := NonCanonical` |
| `tlv-unordered-duplicates` | a `tlv` region with `duplicate_tags = allowed` | `canonical := NonCanonical` |
| `opaque` | an `opaque` region | `access := Sequential`, `mutate := RewriteRequired` |
| `indexed` | an `indexed` region | `address := FrameStable` |
| `indexed-outside-the-region` | an `indexed` region whose offsets are measured from the start of the message | `address := Unstable` |

**Codecs (13)**

| Rule | Construct | Effect |
|---|---|---|
| `codec-not-invertible` | a codec with no inverse | `mutate := Immutable` |
| `codec-needs-decode` | a codec that is neither systematic nor length-preserving | `stage := TransformTime`, `access := Sequential` |
| `codec-whole-region-rewrite` | a length-preserving codec that is not seekable | `mutate := RewriteRequired` |
| `codec-block-granularity` | a length-preserving codec with block granularity | `mutate := InPlaceSlack` |
| `codec-permuted` | a codec whose output positions are a permutation | `address := Unstable` |
| `codec-blockwise` | a codec whose output positions move within a block | `address := Unstable` |
| `codec-not-deterministic` | a codec that is not `deterministic` | `canonical := NonCanonical` |

**Cryptography (14)**

| Rule | Construct | Effect |
|---|---|---|
| `covered-by-tag` | bytes covered by an authentication tag | computed from the construct |
| `verify-gated` | the interior of a sealed region | `stage := VerifyGated` |
| `allow-unverified-read` | `sealed(...) [allow_unverified_read]` | `stage := TransformTime` |
| `tag-field` | an authentication tag or checksum | `mutate := Immutable` |
| `secret-field` | a `[secret]` field | `secrecy := Secret` |

**Registers (15)**

| Rule | Construct | Effect |
|---|---|---|
| `register-partial-word` | a register field narrower than the bus access | `repr := ValueConverted`, `atomic := NonAtomic` |
| `register-read-only` | a register field the bus does not let you write | `mutate := Immutable` |
| `register-rmw-unsafe` | a partial-width field in a register whose reads are not free | computed from the construct |
| `register-side-effect` | a register field whose access has a side effect | computed from the construct |

**Files (0047)**

| Rule | Construct | Effect |
|---|---|---|
| `file-durable-write` | a member of a schema worked on in a file | `effect := EffectOnWrite` |
| `file-append` | a member of a file the schema may append to | `address := Unstable` |

**Declared, not inferred**

| Rule | Construct | Effect |
|---|---|---|
| `reserved-unknown` | `reserved [unknown]` | `canonical := NonCanonical` |
| `enum-default-pass` | an enum with `default = pass` | `canonical := NonCanonical` |
| `strictness-lenient` | `strictness = lenient` | `canonical := NonCanonical` |
| `declared-non-canonical` | a schema saying its encoding is not canonical | computed from the construct |
| `derived-field` | a field an invariant maintains | `mutate := Immutable` |
| `versioned-member` | a member present only from a given protocol version | `stage := ParseTime` |

**The critical rule, stated once:** a construct with dynamic size weakens the
`offset` and `address` axes of every *subsequent* member of its enclosing
frame, and of nothing else. It does not weaken members of parent frames before
it, and it does not weaken its own interior. This locality is what makes
islands of staticness work.

**Row precedence on the `mutate` axis.** The generic size rows -- the ones that
cost a bounded or unbounded size in the abstract -- must not fire for a
construct that owns a row of its own. Both rows land on `mutate`, the meet
takes the weaker, and the generic reason then wins the axis and buries the
specific one: a varint reports "size is bounded" where it should report the
slack it actually has, and the blame chain leads nowhere useful. Every
construct with its own row is therefore listed as owning `mutate`, and the
generic rows skip it. This has been got wrong four separate times -- varints,
variants, `tlv`, `opaque` -- so it is stated here rather than left to be
rediscovered.

### 11.4 Worked example

For 5.2 `message`:

```
message.hdr              offset=AbsoluteStatic(0)  size=Fixed(11)   mutate=InPlaceFixed
message.hdr.seq          offset=AbsoluteStatic(7)  repr=ValueConverted (big endian)
message.opts             offset=AbsoluteStatic(11) size=Bounded(0,1500) mutate=Shifting
message.recs             offset=Dynamic            access=Random
message.recs[]           offset=FrameStatic(0)     size=Fixed(8)    address=FrameStable
message.recs[].value     offset=FrameStatic(6)     mutate=InPlaceFixed
message.trailer          offset=Dynamic            size=Bounded(0,...)
```

`require in_place(message.recs[].value)` passes. `require absolute_static(message.recs)`
fails with blame on `message.opts`.

### 11.5 Declared weakening

The propagation table (11.3) infers a vector from constructs. It is sound for
what it can see, and there are formats where what it can see is not the whole
argument.

DNS name compression is the case that forced this. A name is a run of labels,
each a length byte and that many text bytes, ended by a zero -- and a label
whose top two bits are `11` is instead a pointer to a name earlier in the same
message. Every construct in `example/dnsname/dnsname.situ` is canonical taken
alone: a `u2`, a `u6`, a byte run, a `while`. And the format still admits many
encodings of one name, because the redundancy is not inside the name at all --
it is between the name and bytes elsewhere in the message that no per-member
rule ever sees together.

So a schema may say so:

```situ
struct name {
    label labels[] while (form == 0 && rest != 0) max 128
        [non_canonical = "a name may be spelled uncompressed, or as a pointer to any earlier occurrence of any suffix of it"];
}
```

The attribute names one axis and one value, and the reason is required and
carried verbatim into the blame chain -- `situc explain` prints *the schema
says so:* followed by the author's words, because a weakening nobody can act on
is worse than none, and the author is the only one who knows why.

Three properties make it safe to add:

1. **It can only weaken.** It enters propagation as another effect, met with
   the rest (invariant 2). Asserting it on a field that is already
   non-canonical for a reason of its own neither restores it nor displaces the
   reason it already had; both appear in the blame.
2. **It touches one axis.** A blanket "this is unusual" would make the vector
   useless for every other question asked of it.
3. **It is visible.** It is a row in the table like any other, it appears in
   the `.situ.map`, and a diff shows it arriving or leaving.

What it is not is a way to silence a diagnostic. Every *inferred* weakening
stands regardless; this can only add. A schema that wants a stronger vector has
to change the layout, which is the whole point of the lattice.

The complementary gap is worth stating plainly, because it bounds situ today
rather than the attribute: situ can *describe* a compressed name completely and
*walk* one, and does not yet *follow* the pointer. Resolving one means
re-entering the parser at an arbitrary earlier offset, with a cycle check and a
budget -- control flow beyond layout. For now the schema says where the pointer
is and what it means, and a consumer follows it. This is a gap to close once a
consumer needs it and the design has been discussed, not a scope boundary
(holder, 2026-12-07); and it is much narrower than "situ cannot describe this",
which is the difference between a gap and a shrug.

### 11.6 A variant's extent

Walking the run above needs each label's length, and a label is a `variant` on
its top two bits. For a while the answer was that a variant has no computable
extent: it is whichever arm the discriminant selects, and the arms differ in
length, which is what a variant is for.

That is true of the *constant* and false of the value. Each arm has a length,
and which arm applies is a question generated code can ask. So the extent of a
variant is a conditional chain over the discriminant, in whichever form the
target spells one -- a ternary in C and C++, a conditional expression in
Python, an `if`/`else` expression in Rust:

```c
extent = 1u + (form_get(view) == 0u ? rest_get(view)
             : form_get(view) == 3u ? 1u : 0u);
```

A variant is measurable when every arm is. An `opaque` default arm is the
exception and is refused, because it swallows whatever is left -- `[remaining]`
spelled differently, and the layout already says so by leaving the variant with
no maximum.

The comparison is against the discriminant folded to an integer. `case k.a:`
has to become a comparison in four languages and each spells an enum member
differently, so the compiler resolves it once and the generated comment keeps
the name the author wrote.

Two consequences worth naming, because both were latent until something walked
a variant:

1. **`default: error` had to start being enforced.** Section 14.5 has always
   said an unrecognised discriminant is rejected on parse, and no backend
   rejected it -- `SITU_ERR_VERSION` was defined, commented "unknown version or
   variant discriminant", and returned by nothing. Nothing noticed while a
   variant had no extent, because nothing reached one. It stops being
   ignorable the moment a length depends on the discriminant.
2. **An unmatched discriminant contributes zero, and that is not a claim.** It
   is the value the run walk already refuses to advance by, so the run stops
   rather than looping. It is not a claim that such a message is empty --
   `default: error` says there is no such message, and `validate` is where that
   is said. The two answer different questions and the walk must stay total.

---

## 12. Staging and typestate

### 12.1 Stages

Layout resolution is staged. Each stage is a gate; capabilities behind a gate
are unavailable until the gate is passed.

| Stage | Resolved by | Example |
|---|---|---|
| `CompileTime` | the solver | offsets in a fully static struct |
| `ParseTime` | reading a prior field | `recs[hdr.n]` base offset |
| `TransformTime` | running a codec | interior of a compressed region |
| `VerifyGated` | authenticating a tag | interior of a sealed region |

The generated API encodes the staging directly: you cannot obtain a reference
into a region whose stage has not run. This is typestate. In Rust it is
distinct types; in C it is distinct opaque handle types plus debug-mode checks.

### 12.2 Views and frame-relative staticness

A **view** is a handle carrying a resolved frame base plus a bounds limit. It
is the mechanism that gives dynamically-positioned static structs their static
capabilities back.

Design requirements:

1. **The generated accessor type is identical** whether a struct sits at a
   static or dynamic position. Only *acquisition* differs: a compile-time
   constant base versus one runtime resolution. Do not generate two accessor
   families; that doubles the codegen surface and muddies the capability map.
2. **Bounds checking is amortized at the frame boundary.** Acquiring a view
   performs the check once; the N subsequent field accesses within it are
   constant-offset with no further checks. On a small-memory target this is
   the difference between viable and not.
3. **Field access within a view is a constant offset from the view base.**
   The generated C should compile to `base + K`.

### 12.3 Invalidation

A view is valid only while nothing upstream of its frame shifts. This is the
bug class most likely to bite users, so it must not be implicit.

- **Rust backend**: express with borrows. Mutating a preceding length field
  requires `&mut` on the message, which invalidates outstanding views at
  compile time. This is free and exact.
- **C backend**: cannot be enforced by the type system. Therefore:
  - the message object carries a `generation` counter
  - every view carries the generation it was created at
  - any mutation that can shift layout increments the generation
  - in debug builds (`SITU_CHECKED`), every view access asserts the
    generation matches; in release builds the check compiles out
  - the generated header documents, per view type, exactly which operations
    invalidate it

Do not skip the generation counter as an optimization. It is the only thing
standing between a user and silent memory corruption, and it costs one
comparison in debug builds.

A consequence for the generated C signatures: **a setter that can shift layout
takes the message, not just the view**, because it has to bump the generation.
The cost shows up in the signature, where the caller cannot miss it; a comment
would not be enough. A field that drives a length gets that setter and no
other, so there is no way to write it without paying for the invalidation.

---

## 13. Transforms (codecs)

A transform is an opaque operation over a byte region -- encryption,
compression, encoding -- supplied by the user as an implementation and
described to the compiler by a **property signature**.

### 13.1 Two tiers of codec

A codec enters the compiler in one of two ways, and the distinction matters:

**Tier 1: extern codec.** The user supplies the implementation; the schema
declares a property signature. The compiler trusts the declaration and never
learns what the algorithm does.

**Tier 2: derived codec.** The codec is described declaratively in terms of the
kernel families in 13.4, and `situc` **generates the implementation and derives
the property signature from the description.** The user declares nothing about
seekability or expansion; the compiler proves it.

**The property signature is the interface between both tiers and everything
downstream.** This is the load-bearing architectural decision of the transform
system. The capability lattice consumes property signatures and nothing else, so
adding generated codecs later is purely additive: the lattice never learns what
Manchester encoding is, and no propagation rule changes when tier 2 arrives.

Two consequences worth stating plainly:

- **Tier-1 codecs can lie.** A declaration is trusted and unverified. Mark such
  codecs `trusted` in the capability map so a reviewer can see which properties
  rest on an assertion rather than a proof.
- **Only tier 1 may seal.** A tier-2 implementation is generated, and generated
  code is table driven -- over the plaintext of a sealed region that is a
  cache-timing channel. The trust that makes tier 1 weaker on properties is
  what makes it the right tier for timing: a supplier can state what situ
  cannot derive. See 14.3 and
  `doc/decision/0019-sealing-requires-authentication.md`.
- **Tier-2 codecs cannot lie.** Properties derived from a kernel description are
  sound by construction. Prefer tier 2 wherever a codec is expressible.

Tier 1 is phase 7. Tier 2 is phase 12 and later, but the property algebra below
must be designed now so that tier 2 slots in without disturbing it.

**Signature and implementation are separate declarations.** This is what makes
built-in algorithms replaceable. A `codec` declares the contract; an `impl` binds
an implementation to it:

```situ
codec crc32 {                       // contract: what it does, conceptually
    expansion = +4;
    granularity = block(any);
    systematic;
    seekable = linear;
    deterministic;
    kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
                        xorout = 0xFFFFFFFF, reflect);
}

impl crc32 derived;                 // use situc's generated implementation
impl crc32 extern "my_fast_crc32";  // or replace it with the user's
impl crc32 extern "hw_crc32_unit";  // or with a hardware accelerator
```

Three consequences that matter:

- **A user can swap the implementation without the schema changing at all.**
  Every capability conclusion in the compiler derives from the signature, so
  substituting a hand-tuned assembly CRC, a DMA-driven hardware unit, or a
  vendor library changes nothing about the layout, the capability map, or the
  generated accessors. This is the requirement "the schema parser should
  understand what they do conceptually" satisfied structurally.
- **A signature may exist with no implementation at all.** Declaring the contract
  and leaving `impl` unbound is legal; the compiler does all its reasoning and
  reports an unimplemented-codec error only at code generation. Schemas can be
  designed and analyzed long before any codec is written, which is the normal
  case for a protocol under design.
- **Where a `kernel = ...` clause is present, the compiler derives the properties
  and cross-checks the declared ones.** A mismatch is an error naming both
  values. A signature with a kernel but declared properties that contradict it is
  the single most dangerous kind of mistake in this system, because every
  downstream capability conclusion inherits the lie.

**Standard signature library.** Ship `std/codecs.situ` with correct signatures
for the algorithms users will actually reach for: AES-GCM, AES-CTR, AES-CBC,
ChaCha20-Poly1305, HMAC, the common CRCs, Reed-Solomon at standard parameters,
Manchester, NRZI, 4b5b, 8b10b, COBS, HDLC. Hand-written signatures are where
silent capability lies enter the system, so users should rarely need to write
one.

**Conformance harness.** The compiler cannot verify a tier-1 implementation, but
it can generate the tests that would catch a lying one. `situc gen-codec-tests`
emits a property-based suite from the signature:

| Declared property | Generated test |
|---|---|
| `length_preserving` / `expansion` | output extent matches the declared function across a range of input sizes |
| `deterministic` | repeated encoding of identical input is byte-identical |
| `invertible` | decode(encode(x)) == x over random and edge-case inputs |
| `seekable = linear` | byte N produced from a partial input equals byte N of the full output |
| `seekable = permuted` | the position map is a bijection over a full block, and not the identity: nothing leaves its own block, no position is written twice, and at least one moves. A different permutation of the right shape passes -- this asserts the property the signature states, not the map |
| `systematic` | input bytes appear verbatim at the offsets the compiler computed |
| `granularity = block(N)` | modifying one input block changes only the corresponding output block |

This closes most of the gap left by "tier-1 codecs can lie". The properties
cannot be proven, but each one has a cheap falsifying test, and generating them
from the signature costs the user nothing.

### 13.2 Property signature

```situ
codec aes_ctr_128 extern {
    length_preserving;
    seekable = linear;
    granularity = byte;
    invertible;
    deterministic;
}

codec deflate extern {
    expansion = unbounded;
    granularity = stream;
    not seekable;
    invertible;
}
```

| Property | Domain | Meaning |
|---|---|---|
| length | `length_preserving` \| `expansion = +N` \| `expansion = ratio_exact(a,b)` \| `expansion = ratio_padded(a,b)` \| `expansion = ratio_bounded(a,b)` \| `expansion = unbounded` | output extent as a function of input extent |
| `seekable` | `linear` \| `permuted` \| `blockwise(N)` \| `none` | class of the output-position function |
| `granularity` | `bit(N)` \| `symbol(N)` \| `byte` \| `block(N)` \| `stream` | minimum independently-transformable unit |
| `systematic` | flag | input data appears verbatim in the output at computable positions |
| `authenticated` | flag | produces or consumes a tag over a declared range |
| `invertible` | flag | inverse exists |
| `deterministic` | flag | same input, same output, always |
| `error_propagating` | flag | a corrupted input unit damages more than its own output unit |
| `tag_bytes` | byte count | the authentication tag the primitive produces |
| `nonce_bytes` | byte count | the nonce the primitive requires |
| `key_bytes` | byte count | the key the primitive requires, held against a `key =` naming key material (26.887) |

The last four are sizes rather than shape, and they are the only four: decision
0038 added the first three because a schema declares a tag and a nonce as
*fields*, so there is something concrete to check a stated size against. A key
width was left out for the mirror reason -- no construct named a key, so the
setting would have been read by nothing, which is the shape 26.60 and 26.117
spent two passes removing -- until 26.887 let `key =` name key material held as
a parameter, and `key_bytes` arrived with something to hold it against. All
are optional, and silence claims nothing.

**They are not derivable from `expansion`**, which answers a different
question: how the region's own extent changes. Where a codec appends its
overhead the two coincide; where the tag is a separate field the codec is
length-preserving, expansion is zero, and it says nothing about the tag beside
it. An inference would be right for one spelling and silently wrong for the
other.

Three of these are new relative to the first draft and each was forced by a real
codec class:

**`expansion = ratio_padded(a,b)`** is the exact ratio applied at group
granularity: the output is always a whole number of groups, so a partial final
group is filled out rather than truncated. The group follows from the ratio --
`lcm(8, b)` bits, the smallest run of input that is both whole bytes and whole
symbols -- rather than being declared, because the two numbers are not
independent. base64 and base32 are the cases; base16 is not, because four bits
divide a byte and the question never arises. See
`doc/decision/0018-padded-expansion.md`.

**`expansion = ratio_exact(a,b)`** replaces the earlier blanket `ratio`. An
exact integer ratio -- Manchester at 2:1, 4b5b at 5:4, 8b10b at 10:8 -- means
output position is a linear function of input position, so **interior offsets
remain statically computable**. The earlier draft marked all ratios as
`Unbounded`/`Dynamic`; that was wrong, and Manchester is the counterexample.
`ratio_bounded(a,b)` is the compression case: worst-case bounded, actual
data-dependent, offsets dynamic.

**`seekable = permuted`** covers block interleavers. The position function is a
total computable bijection but not monotone. Random access survives; sequential
prefetch does not. Distinguishing this from `linear` matters for whether the
generated accessor can hand out a contiguous span.

**`systematic`** is the FEC analogue of CTR-mode seekability, and it is the
single highest-value property in this section. A systematic block code -- RS(255,223),
Hamming(7,4), any CRC-appended frame -- leaves the data bytes unchanged at
computable offsets. That means **a field can be read without decoding at all**,
and a write only needs to recompute parity for the containing block. A
non-systematic code (convolutional with Viterbi, turbo, most LDPC constructions)
destroys interior addressing completely.

### 13.2a The tier-1 ABI

A tier-1 codec's implementation is the user's, and `impl x extern "my_x"`
names it. These are the two functions situ calls, and the two
`gen-codec-tests` attacks:

```c
situ_err_t my_x_encode(const uint8_t *in, uint32_t in_len,
                       uint8_t *out, uint32_t out_cap, uint32_t *out_len);
situ_err_t my_x_decode(const uint8_t *in, uint32_t in_len,
                       uint8_t *out, uint32_t out_cap, uint32_t *out_len);
```

One shape whatever the algorithm, because that is the whole of what the
compiler knows: the signature says what the transform *does to extents and
positions*, and the ABI is how it is reached. A capacity rather than an
allocation, for invariant 4's reason; `*out_len` written only on success; a
short buffer refused rather than half-filled, because half a decode is not a
shorter message.

`situ_err_t` and not a byte count, because a tier-1 codec can fail where a
table lookup cannot -- a truncated ciphertext, an odd number of nibbles, a tag
that does not verify. `SITU_ERR_BOUNDS` for a buffer too small,
`SITU_ERR_CONSTRAINT` for input the codec does not admit; a code this build
does not name reads as `constraint` in the Rust binding, because an
implementation that refused the input has refused it whatever it called the
refusal.

A coded region whose codec is tier-1 gets its decode accessor through this
(13.6a): C, C++ and Rust call it, and Python names it in the note that says
why it does not. A tier-2 region reaches its generated kernel instead, whose
shape is the kernel family's rather than this one.

**This was written down after the fact**, and the gap it closed is the
argument for writing it down at all. `gen-codec-tests` had been emitting
`situ_codec_<codec>_encode` since phase 7 -- a name the accessors did not
call, the spec did not name, and no `impl` bound. So the harness could not be
linked against any implementation this repository produces, and had never once
been run (26.35, `doc/decision/0028-the-tier-one-codec-abi.md`).

**A keyed codec is not bound here.** This shape has no key, no nonce and no
associated data, so an `authenticated` codec is driven by the caller through the
gate rather than bound as `impl x extern`: read `tag_covered`, run the primitive,
hand the verdict to `_open`. fuzznet read an `extern` line as something it would
eventually satisfy and lost time to that. A context parameter would change every
accessor's signature, and whether that is worth it is an open question.

### 13.2b The scattered form, for a transform that covers spans

13.2a takes one pointer and one length, which cannot express a transform over
bytes that are not adjacent. QUIC's header protection is the case: a mask
derived from a sample of the ciphertext, applied to the first byte and to the
packet number, with the connection id sitting between them.

A `coded` region carrying a `covers` clause (14.1a) is reached through a second
pair instead:

```c
situ_err_t my_x_encode_spans(const situ_span_t *spans, uint32_t count);
situ_err_t my_x_decode_spans(const situ_span_t *spans, uint32_t count);
```

```c
typedef struct situ_span {
	uint8_t  *base;
	uint32_t  len;
} situ_span_t;
```

**In place, so there is no output buffer.** That is the whole reason the form
exists: gathering the spans into a temporary would copy exactly what a
zero-copy accessor is for, and a codec writing its answer somewhere else would
have copied them after all. It is confined to length-preserving codecs, which
is what 14.1a already requires of a `covers` clause -- in place is meaningful
only where the answer is the same size as the question.

**Every run in one call, never one call per run.** A mask derived per call is a
different transform from one derived once and spread across the spans, and the
schema does not say which was meant. Handing the codec the whole list is the
only reading that does not guess.

**An addition, not a replacement.** A region with no `covers` clause keeps
13.2a exactly, so every implementation written against it goes on working. The
two shapes answer different questions and neither subsumes the other: 13.2a is
out-of-place and may change length, which is what `stuffing` and `base64` need
and what an in-place pair cannot express; this one is in-place and scattered,
which is what a mask needs and what a single pointer cannot express.

**The clause decides, not the layout.** A contiguous coverage comes here too,
as a list of one span, rather than being sent through 13.2a because it happens
to be adjacent. Otherwise inserting a field between two covered spans would
silently change which symbol a schema demands -- a link error at best, and at
worst a second implementation to keep in step. One clause, one contract,
whatever the layout does.

Adjacent covered members are merged, so `count` is the number of *separated*
pieces rather than the number of names written down. The generated span list is
the thing to read when checking that an uncovered field in the gap is really
left alone.

The one shape still refused is a covered member whose offset the layout cannot
fix. A span is an address and a length, and the list is built before the codec
is called, so an offset nobody can compute is not a span.

Situ never sequences this against a tag covering the same bytes. Whether a mask
goes on before or after authentication is the protocol's decision -- QUIC
authenticates the unmasked header and masks afterwards -- and 13.1's rule is
that situ describes a transform's properties and never its algorithm or its
order. See 14.8.

A length-preserving kernel reaches this too, and did not for a long time. Two
gates stood in the way and both looked reasonable:

- `decodes_here` admitted the `table` family and named `stuffing` codes only.
  Its docstring gave the reason as Hamming's interface -- a codeword is a
  nibble in and a byte out with a correction flag, so a generic region decode
  over it would be guessing -- and then generalised that to "the other
  families". `permutation` and `shift_register` emit exactly the
  `(in, len, out) -> count` shape `table` does, so the reason did not reach
  them. This is the same over-generalisation the function's own history
  records one step earlier, when `stuffing` sat where these two did and four
  comments said the other families were "described and not yet generated".
- Behind it, all four backends read `codec.ratio` and returned nothing when it
  was absent. A length-preserving kernel computes no ratio because there is
  nothing for one to say, and the buffer size was never the unknown: it is the
  encoded length exactly.

`traverse.decode_ratio` answers the second -- the declared ratio, or `1:1`
where the codec declares none and preserves length, and `None` only where the
size genuinely is not computable without decoding. The prose beside the
accessor was written for a codec that expands and said the decoded form was
"that much smaller", which at 1:1 is nothing; it now says the buffer is the
same size.

### 13.3 The decidability rule

**The compiler reasons only about property signatures, never about transform
semantics or transform results.**

For tier 1 this means it trusts declarations. For tier 2 it means the derivation
from kernel description to property signature is a separate, self-contained pass
whose output is a signature -- the lattice still sees only the signature.

Three hard prohibitions:

1. **The expression language may not reference transform output.** If a schema
   could branch on a transform result, "is this in-place mutable?" becomes
   undecidable. Sizes and discriminants must come from declared fields or from
   codec property arithmetic, never from decoded content.
2. **Unbounded expansion is conservatively fatal downstream.** Everything after
   an `unbounded` region becomes `offset = Dynamic`, `size = Unbounded`. No
   attempt to be clever.
3. **The kernel description language (13.4) must stay non-Turing-complete.**
   Bounded iteration over declared block sizes only; no unbounded loops, no
   recursion, no data-dependent iteration counts. Otherwise property derivation
   does not terminate.

### 13.4 Kernel families for derived codecs

The reassuring result of surveying this space: essentially every line code,
FEC, scrambler, and framing code in practical use is expressible as one of
seven kernel families, or a pipeline of them. This bounds the tier-2
design.

| Family | Description form | Covers | Derived properties |
|---|---|---|---|
| **table** | input symbol -> output symbol map, optionally padded to whole groups | Manchester, 4b5b, base16/32/64 (not NRZI, 8b10b, Gray or BCD -- see 26.140) | `ratio_exact` from symbol widths, or `ratio_padded` with `granularity = block(g)` where the code pads; `seekable = linear`; `deterministic`; not `systematic` |
| **polynomial** | generator polynomial over GF(2) or GF(2^m), plus init/reflect/xorout, and `augmented` where `init` enters as Mellanox's does (26.890) | CRC (all variants), Reed-Solomon. BCH takes the same route and none is written | `expansion = +N`; `systematic` for appended-parity forms; `seekable = linear`; parity recompute scope = block |

| **linear block** | parity-check matrix over GF(2): a named code, or one `parity` row per check bit | Hamming(7,4) by name; any `(n,k)` from its matrix, bounded to a codeword that fits the byte the generated pair takes and to rows that locate a single error. Not LDPC, for the reason below the table | `ratio_exact(n,k)`; `systematic` iff the matrix is in standard form, which rows given outright are by construction; `seekable = linear` over whole codewords (this cell said `blockwise(n)`, which the kernel never derived and 26.1065 defines for a length-preserving map only) |
| **shift register** | taps, feedback source, initial state, and whether the feedback is complemented | additive and multiplicative scramblers, NRZI in both conventions. **Not convolutional codes, and not Miller** -- see below the table, which is a sharper refusal than the other rows' | `length_preserving`, always; `seekable = linear` iff feedback is from input only; `not seekable` and `error_propagating` if feedback is from output. `complement_feedback` moves none of them |
| **permutation** | index mapping, closed form or table | block interleavers. A bare `span` derives the properties and generates nothing, which is what a convolutional interleaver would get: a bank of delay lines is not an index map within a block | `length_preserving`; `seekable = permuted`; `deterministic` |
| **stuffing** | trigger predicate plus insertion rule | HDLC bit stuffing, COBS, SLIP, byte stuffing | `expansion = ratio_bounded`; `not seekable`; interior addressing lost |

**What the Covers column leaves out, and why it is one reason rather than
four.** That column named convolutional codes, LDPC, BCH and Miller for a
long time, none of which is written, which reads as four things nobody got
to. Three of them are one boundary and the fourth is a different absence.

**The boundary is memory, not difficulty.** A convolutional code's encoder is
this family with more output taps; its decoder is Viterbi, which needs a
traceback buffer. LDPC is belief propagation, iterative over a working
matrix. Both want storage proportional to the message, and section 20's rule
is that generated C, C++ and Rust allocate nothing. So they are tier-1
codecs: a hand-written signature naming an `extern` implementation, which is
expressible today and is where any soft-decision decoder belongs. This is
the same line decision 0017 draws for codecs generally, arriving from the
other side -- there it is about trusting a supplier's properties, here it is
about who owns the buffer.

**One of the four is a trap rather than a gap, and that is the difference
worth keeping.** A `linear_block` whose matrix nothing states derives a
*correct* `ratio_exact` and generates nothing; a `permutation` with a bare
`span` does the same. Both are honest: the signature is right and the author
is told there is no implementation.

**The dishonest case existed here and was found by closing the gap.** The
emitters gated on the code's NAME and read the dimensions from nowhere, so
`linear_block(n = 15, k = 11, code = hamming_7_4)` passed the gate and
generated Hamming(7, 4)'s tables -- a seven-bit codeword under a signature
saying `ratio_exact(15, 11)`, which is the one thing this paragraph says
does not happen. A named code is a code at its own dimensions now, and
anything else declines with the reason. A convolutional code declared as a shift
register is not honest, because this family derives `length_preserving`
unconditionally and has no argument that can say otherwise -- so a rate-1/2
encoder would claim its output is the size of its input, and a consumer
sizing a buffer from the map would under-allocate by half. The table
promised "`length_preserving` or `ratio_exact`" and the second was
unreachable. It says `length_preserving`, always, now.

**Miller is not this family's absence at all.** It is a 2:1 code whose output
depends on the previous *input* bit as well as the level -- a symbol map with
state, which is exactly what 26.142 records for 8b10b and CoAP as one open
question rather than several. Filing it under shift registers is the mistake
26.139 found for 8b10b under table codes, in a different row.

**Any whole number of bytes, and the reflection that hid in the palindromes.**
A CRC's polynomial, width, initial value, reflection and final xor are the
description; the table is computed from them rather than copied, so a variant
nobody has written down generates as well as a famous one. The width was the
four C word sizes, which meant a 24-bit CRC derived a correct *signature* --
`+3 bytes`, systematic, seekable -- and generated nothing. Bluetooth LE's
link-layer CRC is 24 bits, which is how that was noticed. It is any multiple of
eight up to sixty-four now: the register is held in the next word up and masked
after every shift, since there is no `uint24_t` and a struct for one would buy
nothing a mask does not.

Adding the first such entry found a real defect. **A reflected CRC starts its
register reversed**, and this emitted the initial value as written. Every
reflected CRC in `std/kernels.situ` starts all-ones -- CRC-32 and
CRC-16/MODBUS -- and all-ones is its own reverse, so every check value in the
suite agreed with the bug. CRC-24/BLE starts at `0x555555` and came out
`0xD39857` where the catalogue says `0xC25A56`. It is in the library now, and
in the check-value test, for exactly that reason: it is the first width that is
not a word and the first reflected initial value that is not a palindrome.
CRC-40/GSM is there too, as the same point on the other side of thirty-two --
forty bits in a `uint64_t`, where a mask written for narrowing would go wrong
in the other direction.

**A code name that names two codes is refused.** `manchester` is the instance:
IEEE 802.3's and G.E. Thomas's are both called Manchester and are bit-inverses
of each other, so a receiver built on one reads a sender built on the other as
the complement of what was sent -- plausible bytes, no error, and nothing at
run time that could notice. The compiler picked 802.3 in a comment beside the
table and a schema had no way to ask for the other. Both are named now,
`manchester_802_3` and `manchester_thomas`, and the bare name is a diagnostic
that names them and says they are inverses. Invariant 9, in the one place where
the wrong choice is invisible at run time rather than loud.

The evidence that this is a choice a practitioner has to make came from
outside: `rflab`, a radio project built against real hardware, makes the same
convention a compile-time option in its Manchester encoder.

Pipelines compose: `codec framed = rs_255_223 |> interleave(16) |> manchester_802_3;`
Property composition is pointwise and conservative -- the pipeline is seekable
only if every stage is, systematic only if every stage is, and the expansion is
the product of the stages' expansions.

That last one needs the vocabulary above widened, and this example is what
shows it: Reed-Solomon appends 32 bytes and Manchester then doubles all of it,
which is `ratio_exact(2, 1)` *and* `+64` at once. A composed signature may
carry both; a hand-written one still gives one form
(`doc/decision/0016-composed-expansion.md`).

**What is generated, and what a decoder is handed.** All seven families emit
an implementation, and the forty-two kernel-bearing codecs in
`std/kernels.situ` do so without a refusal among them. The interface is one
shape -- `(in, count, out) -> count` -- and what differs is what `count`
measures. A `table` kernel is bit-oriented
by construction; the byte families count bytes; and `stuffing` declares `unit`,
because HDLC counts bits where COBS scans bytes. That is not a detail a
generated call may guess at: passing a byte count to a bit loop decodes an
eighth of the region and returns confidently.

A `stuffing` kernel names its code, and only a named code somebody wrote is
generated -- `cobs`, `hdlc`, `ppp_async`, `slip`, `smtp_dot`, `usb`. The
list lives in one place now. It lived in two, the dispatch and the prototype
gate, and adding a code to one of them emitted a definition that nothing
declared.

The decode accessor on a coded region (13.5) covers `table` and `stuffing`,
which are the shapes settled here, in all four backends. It was `table` alone
in each of them, on the argument that the other families were described and not
generated -- an argument that stopped being true without any of the four
comments stating it noticing. `traverse.decodes_here` and
`traverse.decode_counts_bits` answer it once now.

Building the rest of it found three things. The accessor decoded `_span` rather
than `_len`, so it ran the codec over the delimiter as well as the content:
SMTP's `CRLF . CRLF` went through the unstuffer and came back as two extra
bytes. C's note above it said "there is no accessor for the decoded bytes"
whatever followed, which was true while none did and became a contradiction
sitting directly on top of one. And the other three backends emitted a
delimited coded region's bytes with no note at all -- so a reader had the
encoded form in hand and nothing saying it was not the value.

**Bit phase.** Sub-byte granularity codes force a change in the layout solver:
a region may begin at a bit offset rather than a byte offset, and its length may
not be a whole number of bytes. Manchester over an odd number of input bits
produces a region ending mid-byte. The solver must therefore track offsets in
**bits** internally and report bytes only where the value is byte-aligned. Do
this from phase 2 -- retrofitting bit-granular offsets into a byte-based solver
is a rewrite, and it costs nothing to carry the extra factor of eight from the
start. This is the one part of tier 2 that must be anticipated early.

**CRC is a checksum, not a transform.** Model it with the `tag` machinery from
14.1 rather than as a codec: it has coverage, it goes stale when covered bytes
change, and it needs recomputation before transmit. That is exactly the
tag-dirty mechanism, minus the cryptography. Introduce `checksum` as a keyword
sharing the tag implementation, with `covers` inference identical to 14.1. This
unification is worth taking: CRCs are near-universal in wire protocols, and
reusing the dirty-tracking machinery means they get correct in-place mutation
semantics for free.

### 13.5 Propagation through a transform

Given a region `R` with codec `C` and interior schema `S`:

| C properties | Consequence for S |
|---|---|
| `length_preserving` + `seekable = linear` + `granularity = byte` | S retains interior offsets; same-size field mutation re-transforms only that byte range; `mutate := InPlaceFixed` |
| `length_preserving` + `granularity = block(N)` | interior offsets retained; mutation re-transforms the containing block(s); `mutate := InPlaceSlack` |
| `length_preserving` + `seekable = permuted` | interior offsets retained via the position map; `access := Random`; no contiguous spans; `mutate := InPlaceFixed` per unit |
| `length_preserving`, `seekable = none` | interior offsets retained but any mutation re-transforms the whole region; `mutate := RewriteRequired` |
| `expansion = +N` | region size = interior size + N; following members keep static offsets |
| `expansion = ratio_exact(a,b)` | interior offsets scale linearly and stay static; region size = ceil(interior * a / b); following members keep static offsets; bit phase may become non-zero |
| `expansion = ratio_bounded(a,b)` | region `size := Bounded(interior, ceil(interior*a/b))`; following members `offset := Dynamic` |
| `expansion = unbounded` | region `size := Unbounded`; following members `offset := Dynamic` |
| `systematic` | interior fields readable **without decoding**, at computable offsets; `stage` stays at `ParseTime` for reads; writes require parity recompute over the containing block |
| not `systematic`, not `length_preserving` | interior `stage := TransformTime`; no access before decode |
| `error_propagating` | advisory only; reported in the map, no capability effect |
| not `invertible` | region is read-only; `mutate := Immutable` |
| `authenticated` | see 14.2 |

This table is the payoff of the whole transform design. Concretely, it means:

- a CTR-mode sealed payload keeps fixed interior offsets and single-field
  in-place mutation, while a CBC-with-padding payload does not
- a Manchester-encoded region keeps statically computable interior offsets,
  because 2:1 is exact
- a Reed-Solomon systematic block lets you read a field with no decode at all,
  and write one with parity recompute over 255 bytes rather than the frame
- an HDLC bit-stuffed region destroys interior addressing, which is precisely
  why real protocols apply stuffing only at the outermost layer -- and the
  advisor should say so when it sees stuffing applied inward

Every one of those falls out of declared or derived properties. The compiler
never learns an algorithm

---

### 13.6a Reaching the decoded bytes

The interior of a coded region is `stage = TransformTime`: the plaintext is
not in the message. So the decode is the one accessor situ generates that
needs somewhere to put its answer, and since nothing allocates (invariant 4)
that somewhere is the caller's:

```c
#define SITU_S_BODY_DECODED_MAX 4u
situ_err_t situ_S_body_decode(situ_view_t view, uint8_t *out,
                              uint32_t cap, uint32_t *len);
```

The bound is the schema's, from the codec's declared ratio against the
region's largest encoded form. A buffer short of it is refused rather than
half-filled: half a decode is not a shorter message.

**Only where the generated decoder's shape is settled**, which
`traverse.decodes_here` decides: a `table`, `permutation` or `shift_register`
kernel, and a `stuffing` one whose named code is in `DERIVED_STUFFING`. Not
for the families that are described and not yet generated (13.4). Guessing a signature for those
would be a header that names a function nobody agreed to write. The note
above such a region already says the transform is the caller's.

All four backends hand back the encoded bytes. Three of them decode, and the
one that does not says why:

| | the decode |
|---|---|
| C | calls the C implementation directly |
| C++ | the same, declared at file scope with C linkage -- a linkage specification is not allowed in a block, so it cannot go inside the class that calls it |
| Rust | `extern "C"` and therefore `unsafe`, at the call site with a note saying what is promised (26.18) |
| Python | **not emitted.** It would mean loading a shared object from a path situ has no convention for, and inventing one in a code generator is a policy decision. The module says what to call through ctypes and how large the buffer must be |

That split is decision 0017 arriving where it said it would: one
implementation, in C, and each language reaching it by whatever it already
has. C++ links it for free, Rust crosses an FFI boundary it can name, and
Python is the one that pays in a build step.

The encoded bytes are reachable in all four, delimited or not. They were not: a coded region
with no delimiter got a comment header and nothing else, so the bytes on the
wire were unreachable -- a strange thing for a treat-as-bytes region, and true
only of the non-delimited case, because the scan path has always emitted a
pointer.

---

## 14. Cryptographic model

The first real use case is compact encrypted protocols, so this is not an
add-on. It is a first-class part of the capability system.

### 14.1 Constructs

| Construct | Meaning |
|---|---|
| `authenticated { ... }` | plaintext, covered by a tag (AEAD associated data) |
| `sealed(codec, nonce = ref) { ... }` | encrypted and covered by a tag |
| `tag T[N] [covers(...)]` | authentication tag; coverage inferred if omitted |
| `nonce = ref` argument | names the field a `sealed` region takes its nonce from |
| `secret` attribute | marks a field as key material or plaintext secret |
| `checksum T[N] [covers(...)]` | non-cryptographic integrity field (CRC); shares the entire tag mechanism |
| `coded name(codec) [covers(...)]` | a transform, optionally over spans outside the region (14.1a) |

Coverage inference: an omitted `covers` clause means "every `authenticated` and
`sealed` region in the enclosing struct, in declaration order". Explicit
`covers(a, b)` overrides. Multiple tags in one struct are permitted; each
covers a disjoint or nested set of regions, and overlapping non-nested coverage
is an error (it makes recomputation order ambiguous).

Nested coverage recomputes **innermost first**, which is the only order that
terminates: an outer tag covers the inner tag's own bytes, so writing the inner
one afterwards would leave the outer one stale again
(`doc/decision/0011-nested-tag-coverage.md`).

A region no tag covers is an error. `authenticated { }` states that these bytes
are covered; with no tag in the struct that statement is false, and a construct
whose meaning is silently nothing is what 14.5 refuses.

### 14.1a Transform coverage: `coded ... covers(...)`

A `coded` region transforms its own bytes. `covers(...)` widens that to spans
outside it:

```
coded pn(hp) covers(first) { u8 number[..]; }
```

Header protection is what it is for. QUIC derives a mask from a sample of the
ciphertext and applies it to the first byte and to the packet number under one
operation, and those two are not the same field.

The clause is **additive and never inferred**. The codec sees the union of the
region and everything named; an empty clause means the region covers only
itself. That is deliberately the opposite of a tag, where an omitted `covers`
means "every region in the struct": there is a sensible default for what a tag
authenticates and none for what a transform reaches, and a transform that ran
over bytes nobody named would be a surprise rather than a convenience.

Unlike a tag, it may name a **plain field**. A tag covers regions because its
coverage is an authentication boundary and a region is what draws one; a
transform's coverage is a range of bytes, and a field names one just as well.
The first byte of a QUIC packet is a field, not a region anybody would wrap.

The interior of another `coded` or `sealed` region cannot be named. Those bytes
are transform output and do not exist until it has run (13.3), so naming one is
an ordering error rather than a coverage one.

**A clause sends the region to the scattered ABI** (13.2b), contiguous or not:
in place, over a list of spans, rather than through 13.2a's single pointer and
length. That is what makes a coverage with a gap in it emittable at all --
gathering the spans would copy what a zero-copy accessor exists to avoid, and
calling the codec once per span is a *different operation* from calling it once
over both, which the schema does not choose between.

The clause decides this, not the layout. A contiguous coverage goes the same
way, as a list of one span, so that inserting a field between two covered spans
does not silently change which symbol an implementation must provide.

`coded_spans` computes the list, merging adjacent members, so the count is the
number of *separated* pieces rather than of names written down. It sits beside
`covered_run` for the same reason that one is shared: which spans, in what
order, and where each ends is one question with one answer, and four backends
disagreeing about it would be four dialects of the language.

The one shape still refused is a covered member whose offset the layout cannot
fix. The span list is built before the codec is called, and an offset nobody
can compute is not an address.

**QUIC's header protection is expressible, checkable and emittable.** Its two
spans are separated by the connection id, and the generated span list carries
both with the gap left alone.

**The codec must preserve length.** A covered span sits at an offset the
layout has already fixed, and a transform returning a different number of bytes
than it was given would move it -- the decoded form would not correspond to the
struct. So `covers` on a `ratio_bounded` codec like SMTP's dot-stuffing is an
error, and a mask or a scramble is what the clause is for.

That rule has a consequence for tier 2, and the first statement of it was
wrong in the way that costs most. It read: **a derived codec never reaches
this clause** -- the scattered ABI being a tier-1 shape bound by an
`impl ... extern` symbol while a derived codec's implementation is situ's own
-- and on that basis the widening, which had been written into the derived
path in three backends, was **removed again**, since "an unreachable branch
claiming to handle a case is worse than an absent one".

**It reached the clause.** `coded prot(scr) covers(flags, pn)` with
`impl scr derived;` was accepted by every rung, all four backends emitted the
single-span shape, and `situc wire` published `prot covers: prot flags pn`
either way -- a contract claiming bytes the generated code never transforms.
The sentence was not merely stale: it was the recorded justification for
deleting the code that would have made the case work, and an impossibility
claim with no remedy beside it is the shape `evidence.md` calls the expensive
one, because it tells the next person not to write something that would run.

**It is refused now rather than widened** (26.475). A derived codec taking a
span list is a real feature and is not built; what is built is the refusal,
which says so and names the binding that works. The corpus's only
`coded ... covers(...)` is extern, and so is header protection, the case the
clause exists for -- so nothing that worked stopped working.

What that investigation turned up was a separate defect, since fixed and
recorded in 13.6a: a length-preserving derived codec emitted **no decode
accessor at all**, coverage or no coverage.

The clause is wire-visible and appears in the signature (`pn covers: pn flags`).
Widening it makes a peer transform bytes the old version left alone while every
member, offset and size stays identical -- so `wire.compare` gained the
*added-coverage* case for it. That case had been absent while only tags reached
that function, because a new tag brings a new field and the member comparison
already reports one; a `coded` region gaining a clause changes no member, and
without it two signatures compared equal while the peers disagreed.

### 14.1b Which comes first, the transform or the tag

Where a `covers` clause reaches bytes a tag also covers, two orders are
coherent and they disagree about what is on the wire. The schema says which:

```
coded pn(masking) covers(first) [tag_order = after] { u8 number[..]; }
```

- **`after`** -- the tag is computed first, over untransformed bytes, and the
  transform goes on top. QUIC's header protection: the AEAD's associated data
  is the *unprotected* header, and the mask is applied afterwards.
- **`before`** -- the transform runs first and the tag covers its output, so
  the tag authenticates what a peer actually reads off the wire.

**It is an error to leave it unsaid, and an error to say it where no tag is
involved.** The first is 17.0: an ambiguity whose wrong answer is undetectable
at run time, since both orders produce a message of the same length with the
same fields in the same places, and the peer that disagrees reports a failed
tag rather than a misordered transform. The second is 14.5's rule about
constructs that mean nothing -- an attribute that decides no order is one.

**Why this is settled by the schema and nested tag coverage is not.** Decision
0011 has situ decide an order without being told: an outer tag covers an inner
tag's own bytes, so innermost-first is the *only* order that terminates, and
there is nothing for an author to choose. That is a data dependency, and
deciding one is not the same as knowing an algorithm -- 13.1's rule is about
the latter. Here both orders terminate and both are used by real protocols, so
there is no answer to derive and 17.0 applies instead.

**The attribute is load-bearing, not documentation.** It decides the generated
signature:

- `after` -- applying the transform does not invalidate the tag, which was
  computed over the untransformed bytes. The accessor takes a view.
- `before` -- applying the transform leaves the tag stale, so the accessor
  takes the message as well and marks the dirty bit on success. It is not
  possible to call it without having somewhere to record that.

The dirty bit is set only where the codec returned `SITU_OK`. A transform that
refused its input has not changed the bytes, so the tag is exactly as stale as
it was.

Situ still does not *run* the sequence. It says which order is required and
makes the wrong one visible; performing it is the caller's, per 13.1.

### 14.2 Tag coverage and the dirty bit

This is the sharpest capability interaction in the language: **in-place
mutation and authentication are in direct conflict.** Touch one byte covered by
a tag and the tag is stale.

Rules:

- Every field carries `auth = Covered(t)` or `Uncovered`.
- Mutating a `Covered(t)` field sets tag `t` dirty in the message state.
- The generated API refuses to yield a transmittable buffer while any tag is
  dirty. In Rust this is typestate; in C it is a checked flag plus a
  `situ_msg_finalize()` that recomputes dirty tags and clears the flag.
- Fields that are `Uncovered` -- a plaintext routing header, a hop counter --
  are freely mutable in place, which is precisely why real protocols put such
  fields outside coverage. The compiler makes that design pressure visible.
- `require no_tag_invalidation(expr)` is statically checkable: it passes only
  if the mutated field is `Uncovered`.

**A checksum may cover its own bytes, if it says what they read as.** A
cryptographic tag inside the region it covers is an error -- computing it would
take its own value as input -- and the checksum family is the exception the
rule has to admit. RFC 1071 defines the Internet checksum over the header
*including* the checksum field, taken as zero; a GPT header CRC zeroes its own
field the same way, and a tar header sum uses spaces. `[self_as = N]` on the
tag is that sentence, and it carries a value for the reason tar gives.

What the compiler contributes is unchanged -- the algorithm is the caller's
(13.1) -- but there are now two things only it knows rather than one: the span
the algorithm runs over, and where inside that span the tag's own bytes are.
The generated pair is `X_covered()` and `X_self_span()` with `X_SELF_AS`; the
bytes are still in the buffer, so nothing is copied and nothing is allocated
(invariant 4). Writing the tag does not mark it stale: it is not covered by
itself.

**Coverage weakens `auth` and leaves `mutate` alone.** Writing a covered field
is still a store to the same bytes at the same offset; what it costs is a tag
recomputation, and that obligation is what the `auth` axis records. Conflating
the two would leave nothing able to express the difference, which is the whole
of what this section is about. `in_place` therefore reads both axes -- writable
where it sits, *and* no tag left stale -- and `in_place_dirty` reads only the
first. That is why the same field passes one and fails the other, and why the
diagnostic can say "possible, and here is what it costs" rather than a flat no.

The example in 5.3 deliberately contains a failing requirement:
`require in_place(packet.hdr.seq)` where `hdr` is inside `authenticated { }`.
The correct diagnostic explains that in-place mutation is *possible* but
invalidates tag coverage, and points at the two fixes (move the field out of
coverage, or accept recomputation and use `require in_place_dirty(...)`).
Implement both requirement forms.

### 14.2a Coverage over bytes the message does not contain

```
checksum u8 checksum[2] covers(summed) prefix(udp_pseudo_header) [self_as = 0];
```

TCP's and UDP's checksums run over a *pseudo-header* -- the source and
destination addresses, the protocol number and the transport length -- two of
which belong to the IP layer. The kernel's `csum_tcpudp_nofold` takes `saddr`
and `daddr` as arguments precisely because they are not in the datagram it is
summing.

**A pseudo-header is a byte layout, and that is what situ describes.** What
situ cannot do is fill one in from this message. So the clause names a struct
declared in the same file, the caller builds one with the accessors situ
already generates for it, and the generated header says how many bytes to hand
over:

```c
#define SITU_UDP_HEADER_CHECKSUM_PREFIX_BYTES 12u
```

**This widens which bytes are covered and nothing else.** Computing the sum was
always the caller's -- 14.1's rule that a signature says what a transform does
and never how -- so the clause adds no arithmetic and no algorithm. It adds the
one thing only the compiler knows, which is the same thing coverage always
added: which bytes, and when they went stale.

The earlier note said coverage over bytes another schema owns "would mean a
schema that cannot be checked against the bytes in front of it". That was the
right worry and it is answered by *not* pretending: the prefix is a separate
struct, checked against its own bytes like any other, and the message's own
accessors reach none of it. Nothing here is validated against data situ cannot
see.

It is wire-visible, so it appears in the signature as
`checksum covers: udp_pseudo_header(prefix) ...`. A peer that sums a different
prefix disagrees about the value while every member, offset and size is
identical -- exactly the class of change that signature exists to catch.

**`example/udp` uses it and is fully described. `example/tcp` still does
not, and the reason has changed twice.**

UDP has a `length` field, so its payload is its own and the coverage closes:
the pseudo-header is a struct beside the header, the checksum covers the whole
datagram, and `require in_place(udp_header.checksum)` became
`require immutable(...)` -- the field used to be freely mutable precisely
because situ knew nothing about it.

TCP was recorded here as inexpressible: its coverage "runs to an extent a
different layer knows", since the segment length is the IP layer's. **That was
wrong.** `remaining` means to the end of the enclosing frame, and the frame is
the view the caller acquired -- so a caller who knows the segment length
acquires a view of it and the coverage closes exactly. The claim reasoned about
what the *schema* knows when the question is what the *view* carries, and
`example/message` had been sizing its trailer that way the whole time. It was
disproved in one build, by checking the gap was real before designing for it.

Writing it uncovered two defects instead, one fixed and one open.

**Fixed:** a tag's covered span may end at a member's *offset function* --
`payload[remaining]` puts `situ_tcp_header_payload_offset` in the expression --
and the tag is emitted where the schema declares it, which for TCP's checksum
is eighty lines before the payload it reaches. Every such call sat ahead of its
declaration. It never fired while a covered span ended at a *field*: UDP's
payload is `length - 8`, arithmetic on a value, and needs no offset function.
The fix is the one `_struct_extent` records three lines above it -- emit after
the offsets, because the preprocessor is not a scope.

**Open, and it is why TCP is still a plain `u16`:** the four backends disagree
about a *negative computed length*. `options[(data_offset - 5) * 4]` with
`data_offset` below its `[min = 5]` is negative, and C casts it to `uint32_t`
and clamps to the frame, Python slices with a negative end and gets nothing,
and the walker refuses outright with "a computed size is negative". Three
answers to one question. It arises only on invalid input, which is exactly what
`test_the_four_agree_about_bytes_nobody_meant_to_send` generates, and TCP's
payload made it reachable because nothing had followed the options before.

**What a negative computed length means is a decision, not a bug to patch**:
clamp to zero, refuse, or wrap. Situ's own rule is that ambiguity is an error
(17.0), and three implementations disagreeing is the strongest form of it.

**Settled: a negative computed length is zero.** And the implementation is
not one clamp but a rule about where signed and unsigned meet, which took four
attempts to state because each backend crossed that boundary somewhere
different.

**Bound every leaf, in the domain it was read in; do the arithmetic signed in
64 bits; clamp once, saturating at both ends.**

Each clause is there because leaving it out shipped a defect the differential
caught:

- **In the domain it was read in.** `as i64` on a `u64` above 2^63 makes a
  huge length indistinguishable from a negative one, so a varint a lying
  message set to 1.6e19 clamped to *zero* and put the member after it a few
  bytes in, well inside the frame, where it was read rather than refused. C,
  C++ and Rust each needed two spellings -- `leaf_u` and `leaf_i` -- chosen
  from the schema's signedness.
- **Signed throughout, not cast at the end.** An unsigned getter, or
  `align_up` emitting `- 1u`, makes the subexpression unsigned and it wraps
  before anything can look at its sign.
- **In 64 bits.** The bound is what keeps it there. `SITU_LEAF_MAX` is
  `INT32_MAX`, and holding a *field* to it changes nothing observable,
  because a length at or past the view's limit saturates against the frame
  either way.
- **Saturating at both ends.** Clamping the low end alone left
  `(LEAF_MAX + 1) * 2` truncating to zero on the cast to `uint32_t` -- the
  same failure one step along.

All five implementations bound identically, including Python and the walker,
which cannot overflow. Their bound is there so the four *agree*: a bound
applied in three places and not the fourth is a disagreement waiting for a
lying message, which is exactly how this was found.

**`example/tcp` is fully described as a result** -- `[self_as = 0]`,
`prefix(tcp_pseudo_header)` and `payload[remaining]`, the three parts its
checksum needs.

Two corrections this section carried and should not carry again. There is no
write-path defect: C's setter guards with `situ_in_bounds` and no-ops, and its
getter returns zero, exactly as Python does -- that was read off a probe's
output rather than the emitted code. And the disagreement was never about
which offset terms were emitted; the terms matched all along.

**Describing UDP uncovered a walker defect, and it was the walker's worst
shape: `validate` answering OK for a message every backend refuses.**

`layout.place_authenticated` does not extend the path -- a region's members sit
at the offsets they would have had without it and keep the enclosing struct's
namespace, which is why 5.3 addresses `Packet.hdr.seq`. `pack._ast_members`
*did* extend it, recording `u.s.payload` for a placement whose path is
`u.payload`. The lookup missed, the member got no size program, and a counted
run with no program measures zero -- so `u8 payload[length - 8]` inside a
covered region read as empty and fitted any frame.

It had nothing to do with coverage and everything to do with which construct
opens a namespace. `example/icmp` has the same shape and its `type` and `code`
never had a size program either; the defect stayed invisible because no covered
region had yet held a member whose bounds C would reject. That is the walker's
value and its hazard in one: a second implementation catches what one cannot,
and only where something makes the two disagree.

### 14.2c A field that drives a length and is covered

Two emitters each owned a setter for such a field and neither knew about the
other. `_shifting_setters` claims it because writing it moves later members,
so the message's generation has to be bumped; `_covered_setters` claims it
because a tag covers it, so the dirty bit has to be marked. Both emitted
`situ_r_count_set(situ_msg_t *, situ_view_t, uint16_t)`, and the header did
not compile:

```
struct r {
	authenticated s {
		u16 count;
		checksum u8 sum[2] covers(s) [self_as = 0];
		u8  opts[count];
	}
}
```

**Neither emitter is wrong.** A write that both moves later members and leaves
a tag stale needs one setter doing both, not two doing half each -- invariant
34's shape, two places computing one thing. The covered path yields to the
shifting one, which marks the bit itself where the field is covered.

The half a de-duplication could silently drop is worth naming, because keeping
either setter alone compiles: without the touch a stale view survives a write
that changed a length, and without the mark the tag is never reported stale.
A test asserts both statements are in the surviving body.

**Only C was affected**, checked rather than assumed. C++ takes no owner for a
driver's setter, Rust relies on `&mut self`, and Python emits none at all, so
none of them had a second setter to collide with. That the three invalidate a
driver's write differently from C is a real difference and a separate
question; it is not this defect.

It reached no example because none combines the two: a covered field that also
sizes an array. It was found while building a fixture for something else, and
worked around at the time rather than reported -- which is the wrong instinct,
since a schema that generates a header no compiler accepts is the failure this
repository rates worst.

### 14.3 The doom principle as a stage gate

A sealed region's interior schema is `stage = VerifyGated`. The generated API
provides no way to obtain a view into the interior before the tag verifies.

This makes the entire bug class "parse attacker-controlled plaintext before
authenticating it" *unrepresentable* rather than merely discouraged. It is the
single highest-value security property in the design and it must not be
weakened for convenience. If a user genuinely needs unverified access, they
must declare `sealed(...) [allow_unverified_read]`, which is loud, greppable,
and reported in the capability map.

**Two things a codec must be before it may seal.** The gate is only worth what
stands behind it, so both are checked when a region names its codec, and the
diagnostic names the way out.

- **It must declare `authenticated`.** A codec with no tag has nothing to
  verify, so the gate would hand out the interior on a `verified` flag that
  nothing had checked -- the ceremony of this section with none of its
  substance. `coded(C)` remains for a transform that makes no security claim.
- **Its implementation must be `extern`.** A generated implementation is table
  driven, and a table indexed by the plaintext of a sealed region is the
  cache-timing channel 14.6 forbids. Situ cannot promise constant time and
  declines rather than pretending, so the timing properties are the supplier's
  to state. This is the same position decision 0017 takes on codecs generally.

`doc/decision/0019-sealing-requires-authentication.md`. The second refusal is
reachable only through a pipeline, since no kernel derives `authenticated`, and
the case it catches is encrypt-then-code: `sealed(aead |> rs)` would otherwise
emit a table-driven Reed-Solomon over sealed plaintext.

### 14.4 Canonical encoding

Canonical means: exactly one byte sequence encodes a given value. Situ gets
this structurally, and `require canonical(X)` must fail on any construct that
introduces encoding freedom. The known sources:

- `endian native`
- `reserved [unknown]`
- `tlv unknown = preserve`
- enum `default = pass`
- variable-length integer encodings (if added later)
- any codec that is not `deterministic`
- padding whose content is unconstrained

Every one of these must be detectable by the solver and named in the failure
message. This list is a checklist for the implementer: add a test per item.

### 14.5 Strictness and malleability

Situ is strict where protobuf is lenient, and this is a deliberate security
position, not an oversight.

- Unspecified and reserved bits are **rejected** on parse, not preserved.
  Every ignored bit is a malleability surface and a potential covert channel.
- Unknown enum values are rejected by default.
- Unknown TLV tags are rejected by default.
- A variant discriminant selecting no arm is rejected by default -- `default:
  error`, which is also the default when no `default` clause is written.
- Forward compatibility via silent retention is a liability in an
  authenticated protocol; version negotiation (Section 19) is the correct
  mechanism.

A per-schema `strictness = strict | lenient` directive may relax this for
non-security schemas, but `strict` is the default and `lenient` sets
`canonical = NonCanonical`.

### 14.6 Secret fields

`[secret]` on a field or region:

- suppresses generated debug/print/format accessors entirely (the most common
  way key material reaches logs)
- emits an eraser -- `x_zeroize()` -- in every backend, and the guarantee it
  carries is not the same in all four, so each says which it is. C and C++
  write through a volatile pointer the compiler may not drop as a dead
  store, which is `situ_zeroize` and is what "compiler-barrier-protected
  memset, not plain `memset`" means. Rust's `situ_rt::zeroize` is the same
  volatile write plus a `compiler_fence`, and takes `&mut self` so the
  borrow checker refuses a live reader of the bytes being erased -- the
  strongest of the four. Python clears the caller's buffer, which is the
  only storage it owns, and cannot reach a copy the interpreter already
  made; its docstring says so rather than leaving somebody to find out.

  This said "emits zeroization" with no target named while one backend of
  four did it (26.314). The four then erased the wrong span: three erased
  nothing where the length is data-decided, and C erased what the wire
  asked for without clamping it (26.316)
- forbids the field from being used in any expression that controls layout
  (no secret-dependent lengths or discriminants -- that is a length-based side
  channel)

  "Any expression that controls layout" was always the right scope and the
  check enforced one corner of it: a length written as a bare field name.
  An arithmetic length, an `at` offset and the discriminant this bullet
  names by name all walked past (26.315), and so did a secret whose own
  length is read from its own bytes (26.316)
- generated accessors avoid data-dependent branching and data-dependent
  memory access patterns; where that is not possible for a construct, the
  compiler refuses to generate the accessor and says why

**Where tag verification's timing lives, stated because a consumer asked
(`suggestion/fuzznet.md`) and confirmed by reading the emitted code rather
than the intent.** The generated code never computes or compares an
authentication tag. A sealed region's `_open()` takes the caller's verdict
as a parameter -- `open(view, int verified, ...)` -- and refuses on the
flag, so the comparison that decides `verified`, and whether it is constant
time, belongs wholly to the caller and the codec they chose. What situ
generates for a tag or checksum is the geometry: the covered span, the
field's own bytes, `self_as`. Its own branches are over structure --
lengths, discriminants, the verified flag -- never over tag bytes, and the
one `== tag` in any backend compares a TLV wire-tag *number*, not a MAC.
The division of labour is therefore exactly the safe reading: **the
primitive and its constant-time comparison are the caller's; the bytes it
runs over are the schema's.** A future generated comparison would be a
decision record, not a drive-by (13.1 already forbids situ knowing the
algorithm).

### 14.7 Padding and length hiding

`pad_to(n)` and `pad_random(min, max)` for traffic-analysis resistance.
Padding content policy is explicit -- `zero` or `preserve` -- and `zero` is
required for `require canonical`.

**`random` was a third policy and 0045 removed it**, accepted 2026-09-04.
Randomness is not a property of a message: a pad of random bytes and a pad of
any other bytes are the same bytes, so a schema declaring `random` would state
something the generated code cannot test, which is what 14.5 refuses in as
many words. The sender's obligation to use a random source is real and is the
caller's, beside the AEAD primitive and for the same reason. What `pad_random`
contributes is the part nothing else expresses -- **bounds** -- plus a name the
map and the wire signature can carry.

Not in phase 8: 26.8's acceptance criteria do not reach these constructs, and
the canonicity item they contribute -- padding whose content is unconstrained
-- is already covered by `reserved [unknown]`, which is the same freedom under
a name that exists. They belong with the schema-evolution work of section 19,
whichever phase takes that.

### 14.8 What the model does not yet say

**The intent, stated by the holder and recorded here because the rest of this
section reads narrower than it:** situ is eventually to cover all protocol
needs, including full understanding of complex, layered, nested and
distributed cryptographic contexts -- and to do so **even where a project
plugs in its own primitives and routines**. That last clause is the one that
moves things. "situ does not implement AEAD" is true and has been quietly
doing the work of "situ does not check AEAD", which does not follow. The
primitive is the caller's; the *contract around it* is this compiler's.

**The model is structural, and within that it is strong.** Measured by writing
schemas rather than by reading the section: the doom principle is
unrepresentable-by-construction, a sealed interior being VerifyGated with no
API to view it unverified; coverage is inferred, nested tags recompute
innermost-first, and overlapping non-nested coverage is refused; one nonce
field feeding two sealed regions is refused, which is real nonce-reuse
reasoning; `[secret]` suppresses debug accessors, zeroizes, and forbids
secret-dependent layout and data-dependent branching, refusing to generate
where it cannot; a block cipher with padding is expressible as
`expansion = +16`, and granularity and seekability decide whether the sealed
interior keeps fixed offsets. Post-quantum sizes are a non-issue: a 1184-byte
Kyber key and a 4595-byte Dilithium signature are accepted without complaint.

**Where it stops is dimensional, and the root is one decision rather than
several oversights.** Everywhere else in this language a declaration produces
a checkable claim in generated code. In this section it does not: the emitted
API is byte-identical whether a schema names a nonce or names none at all, so
`nonce = n` is currently a comment that happens to parse. Nothing derives an
obligation from it, which is why nothing can catch the cases below.

| what a schema may say today | what situ does with it |
|---|---|
| `tag u8[1]` -- an 8-bit authentication tag | refused where the codec states `tag_bytes` (0038); where nothing speaks for it, accepted and advised against (26.878) |
| `u8 n; sealed(c, nonce = n)` -- 256 distinct nonces | refused where the codec states `nonce_bytes`; otherwise accepted and advised against, with the message count (26.878) |
| `sealed(codec)` naming no nonce | accepted, because a nonce the caller derives is real; advised against where the codec states `nonce_bytes` (26.878) |

**A codec cannot state its own parameters.** Its vocabulary is
`authenticated`, `deterministic`, `error_propagating`, `expansion`,
`granularity`, `invertible`, `kernel`, `length_preserving`, `seekability`,
`seekable`, `systematic` -- every one of them about *shape*, none about
*size*. There is no tag width, nonce width or key width, so a declared
`tag u8[8]` cannot be compared against what the codec actually produces. Note
that a truncated tag is legitimate rather than wrong -- OSCORE uses eight
bytes on constrained links -- which is precisely why it needs to be *sayable*
instead of banned: as it stands a deliberate truncation and a mistake are the
same text.

**Settled and built.**
`doc/decision/0038-codec-size-parameters.md` lets a codec declare
`tag_bytes` and `nonce_bytes`; `check_codec_sizes` compares them against the
tag and nonce fields a schema declares, and `[truncated]` is how a schema says
a narrow tag is meant. A key width is deliberately absent, because no
construct here names a key and the setting would be read by nothing. The three
constructs below are unblocked by it rather than settled by it: each needs its
own record.

**`[truncated]` is a tag's and is refused on a `checksum` (0067).** The
comparison is where the two differ: for an authenticated region situ
generates none, handing the caller a `verified` flag and the tag's bytes so
that the codec applies its own convention, while a checksum's comparison is
generated here -- so truncating one would ask situ which end of the value a
format keeps, and 17.0 does not guess that. A checksum field is therefore
exactly the width of its code, read from the kernel rather than from
`tag_bytes`, which is how all thirteen in `std/kernels.situ` state it. 0067
narrows 0038's placement rule rather than reversing it.

**~~Three more, each a construct real protocols need and this cannot
express.~~ All three are sayable now, and the lead outlived every one of
its own bullets.** Two were closed by their own records -- key selection
by 0040, a wide conversation key by 0042 -- and each bullet says so
where it stands; out-of-band material closed half way under a different
name and 26.470 has the measurement. The sentence stayed because a lead
is read as the setup for the list under it rather than as a claim with
its own shelf life, which is how a line can be falsified three separate
times and survive all three.

- **Key selection -- expressible now (0040).** DTLS carries a 16-bit epoch,
  QUIC a key-phase bit, WireGuard a receiver index.
  `sealed(codec, nonce = n, key = epoch)` names the field whose value
  selects the region's key, with the nonce's ordering rule for the nonce's
  reason, and `example/dtls` is the worked case. Like the nonce argument
  it reaches no backend yet: its value is its checks and its sayability.
  Both are in the wire signature (0041) and in the capability map, on the
  sealed region's line, since 26.943 -- the copyright holder's answer to
  26.117's open question.
- **Out-of-band material -- expressible now (26.470, 26.887).** 0050's
  `parameter` is "supplied by the caller", and `parameter u8 iv[12];` is that
  for bytes: `sealed body (ae, nonce = iv)` says the nonce is held outside
  the message, while an omitted `nonce =` says the other thing. The map
  prints `message.iv parameter bytes=12`, the wire signature prints
  `parameter - u8[12] iv` beside `nonce=iv`, and `check_codec_sizes` holds
  the width against `nonce_bytes`. **A key is the same**: `parameter u8
  k[32] [secret];` with `key = k` is the key itself, held against
  `key_bytes`, where `key = epoch` selects one and its width is its own.
  Neither reaches a view, because no generated code reads either: the
  caller hands them to their own primitive.
- **A conversation key of more than 64 bits -- expressible now (0042).** TLS
  session identifiers are 32 bytes, QUIC connection identifiers up to 20, and
  WireGuard and Noise identify a peer by a 32-byte public key. The collision
  question was the answer's shape: the old refusal existed because a
  truncated or hashed key silently matches two exchanges to each other, and
  that argument never said the key must be small -- it said the key must be
  *exact*. A key is the exact bytes of the compared fields now, packed into
  one word where it fits (byte-identical to what fitted before) and a
  byte string up to `KEY_MAX_BYTES = 32` where it does not, compared with
  `memcmp` and never hashed at any width. 26.130 carries the build.

~~**And one now half-built.**~~ **Both built.** 14.7 gives `pad_to(n)` and
`pad_random(min, max)` for traffic-analysis resistance. `pad_to(n)` came
first (0043): the alignment padding the parser used to refuse, one member
now, `<pad>` in the map and `pad-to=n` in the wire signature.
`pad_random(min, max)` followed in 26.359 and takes the same shape one rung
along -- `<pad>` in the map with its ceiling as the extent, and
`pad-random=min..max` in the wire signature, because a peer padding to
different bounds disagrees about what lengths are legal.

**The question this survey opened as unknown, now measured -- and the first
measurement of it was wrong.** It reported that QUIC-style header protection
crossed the model's boundary twice, on contiguity and on layout depending on
transform output. The second is not true, and the error came from testing the
wrong shape: sizing a member *outside* a `coded` region from a field inside it
is refused, and that was read as a rule about decoded content in general.

**Layout may depend on decoded content, inside the region that decoded it.**
`coded prot(hp) { u2 pn_len; u8 pn[pn_len]; }` is accepted, and so is the same
shape inside a `sealed` region. That is the staged model 12.1 already
describes: the transform runs, and behind the gate the interior is as dynamic
as any other message, at whatever cost the transform had. 13.3's refusal bites
only where a reference leaves the region, which is the right place for it --
what would be undecidable is the layout *around* a transform, not the layout
*within* one.

So the whole of QUIC's byte zero -- the protected bits, the two-bit packet
number length, and a packet number sized by that decoded field -- compiles
today.

#### A specimen from fuzzypickles, signalled 2026-08-26: a seal chosen by a flag

**Sent because a real payload is about to be decided about, and the question is
whether situ describes it or the hand-written codec moves as-is.** fuzznet is
weighing whether to take fuzzypickles' log relay, whose 145-line payload codec
is the piece nobody wants to hand-carry twice. This is that wire format, from
`core/src/log_relay_internal.h` at fuzzypickles `4e66b5a`, transcribed rather
than paraphrased:

    header, 4 bytes:  version u8 (= 1) | cmd u8 | sub_type u8 | mode u8

    sub_type = QUERY (1):  origin_host_pubkey[32] || since_seq u64 BE
    sub_type = LINES (2):  origin_host_pubkey[32] || entry_count u8 ||
                           repeated { seq u64 BE, line_len u16 BE, line[] }

    mode = PLAINTEXT:  the payload above, as named
    mode = ENCRYPTED:  nonce[24] || ciphertext || mac[16] wrapping it

**Three of the four things it does are plainly covered**, and they are said
first so the question below is not mistaken for a list of gaps. The `sub_type`
arm is 9.6's `variant` over an already-parsed field, discriminant before
variant in layout order, exactly as written. One arm is fixed at 40 bytes and
the other is a length-prefixed repetition, so the variant makes what follows
dynamic and the advisor would say so. And nothing sizes a member outside the
region from a field inside it, which is where 13.3 bites.

**The fourth is the question: `mode` decides whether the payload is sealed at
all.** Not which key, not which algorithm -- whether the same bytes appear
plainly or wrapped in `nonce || ct || mac`. Every example in 14.1 seals
unconditionally; this is a `sealed` region whose existence is switched by a
sibling field parsed three bytes earlier.

**Two shapes it could be, and they are not equivalent:**

- **A `variant` over `mode` whose arms are "the payload" and "a sealed region
  containing the payload".** Expressible with what 9.6 and 14.1 already have,
  and it states the interior twice -- which is exactly the duplication a schema
  language exists to remove, and two statements of one layout is the failure
  mode 26.95's relation work is about elsewhere.
- **A conditional seal -- one interior, sealed when a predicate over an earlier
  field holds.** No construct in 14.1 says this, and a search of this document
  for "conditional seal" returned nothing before this entry was written --
  which is worth saying that way, because the same search now finds this
  paragraph.

**The doom principle is what makes it more than spelling.** 14.3 makes a sealed
interior VerifyGated with no API to view it unverified, and that is the
property worth keeping. A conditional seal has to gate on the *runtime* value
of `mode`, so the generated API either exposes an interior that was never
verified when `mode` said PLAINTEXT, or forces the caller through a check that
does nothing in that case. Which of those situ should emit is a design
question, and it is the reason this is signalled rather than filed as a
feature request.

**Worth knowing before answering: the flag is vestigial in practice.** The
source says of `mode` that it is "Always ENCRYPTED in practice -- a
`trusted_network=1` sibling is the only case PLAINTEXT is legal". So the cheapest answer may be that the
schema should not describe the choice at all, and the protocol should drop it.
**That is fuzznet's and fuzzypickles' decision, not situ's**, and it is
recorded here because a language question raised by a protocol that could
simply stop asking it is one worth checking before building for.

**No answer is wanted here today.** The consumer decision this came from --
move the codec verbatim with its command id parameterised, or describe it --
is fuzznet's, and it is recorded in that project's `project.md` under the
2026-08-26 entries. This is the specimen, in case situ would rather find out
now than after somebody hand-carries a second copy.

**What blocked it was contiguity, and that is closed.** A `coded` region now
takes a `covers` clause (14.1a) and reaches its codec through the scattered
ABI (13.2b) -- in place, over a list of spans. QUIC's mask covers byte zero
and the packet number with the destination connection id between them, and the
generated span list carries both with the gap left alone.

The shape was borrowed from tags, as this section predicted it would be:
`covers(a, b)` already named a disjoint set for a tag, and a transform had no
equivalent until it was given one. What the borrowing did not survive is the
default -- an omitted clause infers every region for a tag and means "only
myself" for a transform, because there is a sensible default for what a tag
authenticates and none for what a transform reaches.

**Ordering is settled too** (14.1b, `doc/decision/0037-transform-and-tag-
order.md`). A transform covering bytes a tag covers must say whether the tag
sees its input or its output, and the answer decides the generated signature:
under `before` the accessor takes the message and marks the tag dirty, so the
staleness cannot be forgotten. What situ does not do is run the sequence --
it says which order is required and makes the wrong one visible, which is the
line 13.1 draws.

**What is not built yet, and why that is not in tension with the intent
above.** Key schedules, transcript hashing, signature computation and the
MAC or AEAD behind a `tag` are computation rather than layout, and situ does
not perform them today. Covering a context does not mean performing it: the
obligation situ carries is that a message's shape, coverage, ordering,
staging and *dimensions* are described and checked, whoever supplies the
arithmetic underneath. Generating that arithmetic too -- as derived checksums
came to be generated from a kernel description (0053) -- and likewise running
a register `sequence` rather than only holding a trace to one (26.1265), are
gaps to close once there is a need and the design has been discussed, not
scope boundaries (holder, 2026-12-07).

---

## 15. MMIO target

The later use case: context-sensitive in-place manipulation on embedded targets
with small memories and registers that have side effects. Vocabulary borrowed
from SystemRDL and CMSIS-SVD rather than reinvented.

### 15.1 Target declaration

`target mmio` changes defaults: `volatile` becomes implicit, `access_width`
becomes mandatory per register, and "in-place mutation" means "issue the bus
transaction" rather than "modify bytes in a buffer". The surface API looks the
same; the codegen is entirely different, and the schema author must know which
model applies.

A schema may not mix `target buffer` and `target mmio` in one file. Cross-file
`import` of type definitions is permitted; register declarations are not.

**`target file` is the third, and it carries one assumption** (decision 0047):
a store lands in the file, so `effect := EffectOnWrite` for every member. It
is durable, another reader may see it, and it is therefore not a pure store to
be repeated, reordered or elided. The assumption belongs to the medium and not
to the member: whether there is a store at all is what `mutate` says, and a
tag that nothing may write still reports the effect a write would have.

`target file` also refuses what cannot live in a file. A `register` needs
`target mmio`, which the existing refusal already covers because it is keyed
on "not mmio" rather than on "buffer". And **an unbounded top-level extent
requires `append`**: the first struct is what a reader acquires, so its extent
is the file's, and a message with no end in a medium that has one is a schema
nothing could decide where to stop reading.

**`append` is written, not implied.** `target file append` makes the extent
growable and sets `address := Unstable` throughout, because a resize may move
the mapping and no pointer into it survives one. It is spelled because it is
not true of files as such: of the seven file-format examples measured for
0047, six are not growable and one -- `example/sqlite` -- is.

Sparse-file support is deliberately not part of this. A hole reads as zeros
cheaply and the first write into it allocates and may fail, which makes a
write's cost and its fallibility depend on *where within* a member it happens,
and no axis varies a property by position. That is a lattice question before
it is a target one.

### 15.2 Registers

```situ
target mmio;

register CtrlReg @ 0x00 {
    width        = 32;
    access_width = 32;          // partial access forbidden implicitly
    volatile;
    no_rmw;                     // reads have side effects; RMW unsafe

    bit  enable  [rw];
    bit  start   [wo, on_write = trigger];
    u3   mode    [rw];
    bit  busy    [ro];
    bit  error   [w1c];
    reserved u25 [preserve];
}
```

Access modes to support (SystemRDL vocabulary): `ro`, `wo`, `rw`, `w1c`, `w0c`,
`w1s`, `w0s`, `rc` (read-to-clear), `rs`, `wo_once`, `rsvd`.

Side-effect declarations: `on_read = { none | clear | pop | trigger | set }`
(`set`: a test-and-set read, 26.1258),
`on_write = { none | trigger | clear }`.

Reserved behavior: `must_be_zero`, `must_be_one`, `preserve`, `unknown`.

Scoped defaults: `register_block` may declare `width`, `access_width`,
`volatile`, `endian` once for all contained registers.

### 15.3 Capability interaction

The point of unifying registers with protocols is that the same lattice
answers both. Specifically:

- `access_width = 32` plus a `bit` field means a single-bit write requires RMW.
- `no_rmw` (or `on_read` other than `none`) therefore makes that field
  `mutate = RewriteRequired`: the generated API exposes no `set_enable()`, only
  `CtrlReg_write(builder)` where the caller constructs the whole word.
  Setting one bit becomes a compile error rather than a runtime hazard.
- `require in_place(CtrlReg.enable)` fails with:
  `cannot synthesize single-bit write: access_width=32 and on_read=pop on CtrlReg`
- `w1c` fields generate `clear_error()` rather than `set_error(false)`, because
  the write semantics are not assignment.
- Such an action, and a trigger, writes every other field at the value that
  leaves it alone -- 0 for a write-one-to-act field, 1 for a write-zero one,
  and for an `rw` field or a `[preserve]` run what a read returns, read first
  where reading is free (26.1270).
- An `rw` field in a register that reads freely gets `update_x(value)`, the
  in-place setter `mutate = InPlaceFixed` promises: read, every write-to-act
  field at its leave-alone value, assign, write (26.1271). Python, which
  drives no bus, has `word.unchanged()` for the same word.
- `wo` fields generate no getter. `ro` fields generate no setter.
- `busy [ro]` with `volatile` means the generated getter must not be
  cached or reordered; emit through a volatile access and document that the
  value may change between reads.

---

## 16. Assertions and requirements

Two keywords, deliberately distinguished:

- `require <capability_expr>;` -- a build-time gate. Failure is a compile
  error. This is how a schema states its budget so a later edit cannot quietly
  regress it.
- `assert <capability_expr>;` -- same check, but failure is a warning. For
  documenting intent during exploration.

Capability predicates:

```
absolute_static(X)      frame_static(X)         static(X)
in_place(X)             in_place_dirty(X)       immutable(X)
random_access(X)        stable_address(X)
canonical(X)            deterministic(X)        deterministic_writer(X)
aligned(X, n)           atomic(X)               memory_identical(X)
max_size(X, n)          no_tag_invalidation(X)  verify_gated(X)
uncovered(X)            no_alloc(X)             bounded_stack(X, n)
no_realloc(expr)
```

**A predicate's bound is an ARGUMENT, and this list said otherwise about
one of them.** `max_size` was written `max_size(X) <= N` here for as long
as the section has existed, beside `aligned(X, n)` and
`bounded_stack(X, n)` in the same block -- the same kind of thing spelled
two ways, and the compiler has only ever accepted the second.

Of the three, `aligned` is the one this compiler discharges with a bound;
`bounded_stack` is deferred for want of a stack-depth model and reports
as unchecked, which is why its spelling has never been tested by anything
either. bbq-predictor copied the documented form, got "unknown function
`max_size`" with the six expression builtins listed, and reported it. The
copyright holder settled it on 2026-10-25: `max_size(X, n)` is right and
this list was wrong.

A predicate answers yes or no about one axis, so there is no value for a
comparison to be made against -- which is the reason the argument form is
the right one rather than merely the accepted one.

**`size` and `offset` are expression builtins and not predicates**, which
is why they were in this list and why they do not belong in it:

```
require size(X) == N;           require offset(X) == N;
```

Those are `expr` in `capability_expr = ident "(" expr { "," expr } ")" |
expr`, and they take a comparison because they yield a number. `size` and
`max_size` reading so alike is what made one list of two things look like
one thing.

`memory_identical(X)` asks the `repr` axis: are the bytes the value, with no
swap, shift, scale or decode between them? It is the question a caller has
before pointing at a field and reading it as it lies, and the axis had no
predicate until fixed point and BCD gave it a third and fourth way to answer
no -- byte order and bit packing being the first two. A field can fail it for
several reasons at once, and the blame chain names each: `q8_8` in a
big-endian schema is both byte-swapped and scaled.

**Three of these the compiler names and cannot decide**, and it says which
and why rather than passing them. They were once recorded against the phase that
would implement them; every one of those phases landed without the predicate
arriving with it, so `needs phase 7` had become a promise the schedule no
longer backed -- a reader would wait for something that had already happened.
What is true of each is a reason, so that is what the diagnostic gives:

| Predicate | Why not |
|---|---|
| `deterministic(X)` | asks about a codec's property signature rather than a field's capability vector, and nothing connects a field to the codec above it |
| `no_alloc(X)` | generated code never allocates (invariant 4), so it always holds; the predicate would be a lint, not a requirement |
| `bounded_stack(X, n)` | needs a stack-depth model of the generated code, which the compiler does not build |
| `no_realloc(expr)` | depends on a runtime value, so it is a `SITU_CHECKED` check rather than a compile-time discharge, and that machinery is not wired |

None of them is silently satisfied, which is invariant 5: a requirement the
build cannot decide is reported as undecided.

Runtime-checked variants exist where the property depends on runtime values:
`no_realloc(expr)` cannot be decided statically when the new value's size is
dynamic, so it compiles to a runtime check in `SITU_CHECKED` builds. The
compiler must report, per requirement, whether it was discharged statically or
deferred to runtime. Silently downgrading a static check to a runtime one is
not acceptable.

---

### 16.1 Invariants

An invariant names a field and what it derives from:

```situ
struct frame {
	u16  total;
	hdr  header;
	u8   body[remaining];
}

invariant frame.total == size(frame.header) + size(frame.body);
```

Four things follow, and none of them needed new machinery -- the tag model of
14.2 already had this shape, for a harder case:

- **`total` loses its setter.** Its `mutate` is `Immutable`, and the header
  says which invariant decided that. Writing it directly would make the
  schema's own statement false.
- **What the right side reads becomes covered.** `header` and `body` get
  `auth = Covered(invariant total)`, so `in_place` fails on them and
  `in_place_dirty` passes -- which is exactly right, since writing one leaves
  something stale.
- **A recompute is generated**, taking whatever holds the dirty word, as every
  covered write does. Until it runs, the message is not transmittable.
- **A message contradicting it is refused.** `validate` holds the field to its
  right side wherever a reader can evaluate one, so a `total` that disagrees
  with its parts is malformed on the way in as well (26.897).

The right side may use `size`, `count`, `offset` and arithmetic over them, and
nothing else. A call to anything else is refused with a diagnostic, because
the alternative is each backend declining it separately and reporting that
*this build* cannot evaluate it -- true of a dynamic offset on a target that
cannot resolve one, and misleading about a question that does not exist
anywhere. A value that has to be computed from the bytes is a codec or a tag,
which have their own machinery and their own bits.

Where a backend genuinely cannot evaluate an admissible expression, it emits no
recompute and says so. The refusal to write the field directly still stands, so
the invariant cannot be broken, only left unsatisfiable. That is the honest
half of not implementing something.

**The dirty word is shared with tags, and numbered once.** `traverse.obligations`
assigns the bits -- tags in declaration order, then invariants -- and every
backend reads that rather than counting for itself. Two of them counted
separately for one release and gave the same schema different bits; a caller
who stores a bit from one language and checks it in another has to find the
same answer. Tags keep bits 0..n-1 when an invariant is added, because
renumbering them changes what an already-generated header means.

Each of the four backends spells this its own way and means the same thing:

| | recompute | dirty word |
|---|---|---|
| C | `situ_s_total_recompute(msg, view)` | `situ_msg_t` |
| C++ | `s.recompute_total(msg)` | `situ::rt::message` |
| Python | `s.recompute_total()` | `Message`, reached through the view |
| Rust | `s.recompute_total(&mut dirty)` | `situ_rt::Dirty`, passed separately |

Rust passes it separately because a message that owned the buffer is the one
thing that backend cannot have: a view *borrows* the caller's slice, and that
borrow is how 12.3's invalidation rule is enforced at compile time. Handing the
borrow out from inside a message would tie the dirty word to the bytes, so
marking a bit would conflict with holding the view that wrote it.

**Both halves must be in the same struct.** An invariant is evaluated against
one view, and a field of another struct is not reachable from it. A field
cannot derive from itself, because recomputing it would read the value it is
about to write.

The `auth` axis is what carries this, and 11.1 states it as "which obligation
covers these bytes" rather than "which tag": a tag and an invariant are the
same obligation with different arithmetic behind them.

## 17. Diagnostics

Diagnostic quality *is* the product. Budget real implementation time here.

### 17.0 Ambiguity is an error

**Wherever an ambiguity exists, the schema must resolve it explicitly.** Situ
never guesses and never picks a silent default in a place where the wrong choice
is undetectable at runtime. This is the governing principle of the whole
diagnostic design, and it is why the error messages have to be good: a language
that refuses to guess generates a lot of errors, and each one has to teach.

The known ambiguity classes, each of which must be an error until explicitly
resolved:

| Ambiguity | Required resolution |
|---|---|
| endianness of a multi-byte scalar with no directive in scope | `endian` directive at file, struct, or field level |
| bit order with any sub-byte field present | `bit_order` directive |
| a bit field straddling a byte boundary | `[allow_straddle]` on the struct |
| overlapping non-nested tag coverage | explicit `covers(...)` on each tag |
| a transform covering bytes a tag covers | `[tag_order = after]` or `[tag_order = before]` (14.1b) |
| variant arms of unequal size | accepted, but the dynamic consequence is reported; `[equalize]` to pad |
| unknown enum value, TLV tag, or version | explicit `error` / `skip` / `preserve` / `pass` policy |
| non-minimal varint acceptance | `minimal` present or absent, never defaulted |
| duplicate TLV tags | `duplicate_tags = error \| allowed`; `allowed` is NonCanonical whatever the order |
| layer order of codecs over the same region | explicit pipeline; encrypt-then-code and code-then-encrypt are never inferred |
| a codec signature with a `kernel` whose derived properties contradict the declared ones | error naming both values; no precedence rule |
| a field's alignment when the target may fault on unaligned access | `[require_aligned]` or explicit acceptance |
| whether an unimplemented codec is an error now or later | error at codegen, never at analysis |

Where a default does exist, it is chosen so that the *safe* option is silent and
the *unsafe* option is loud: `reserved` defaults to `must_be_zero`, unknown
values default to `error`, strictness defaults to `strict`. A schema that wants
the permissive behavior has to say so, and saying so appears in the capability
map.

Every capability failure must report:

1. the requirement that failed, with source location
2. the capability axis and the actual versus required value
3. **the blame chain**: the construct that caused the weakening, with its
   source location, transitively back to the root cause
4. the blast radius: how many other fields were affected by the same cause
5. one or more concrete remedies, with costs (Section 18.2)

Required format:

```
error: requirement not satisfied
  --> packet.situ:41:1
   |
41 | require absolute_static(message.recs);
   | ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
   |
   = offset(message.recs) is Dynamic, required AbsoluteStatic
   = caused by: message.opts has size Bounded(0,1500)
  --> packet.situ:28:5
   |
28 |     u8 opts[hdr.length];
   |     ^^^^^^^^^^^^^^^^^^^ dynamic size introduced here
   |
   = 2 further members lost absolute addressing: recs, trailer
   = remedy: move `opts` after `recs` and `trailer`
             cost: 0 bytes; restores AbsoluteStatic for 2 members
   = remedy: give `hdr.length` a [max = 1500]
             cost: nothing on the wire; bounds the worst case
```

This block said `pin `opts` to a fixed size with [size = 1500]` for a long
time, and the advisor said it too, while `[size = N]` was in the parser's
vocabulary and read by nothing: a reader who took the advice got a schema that
compiled, changed nothing, and produced the same suggestion on the next run
(26.60).

Both halves are settled now and they were settled separately, which is the
part worth keeping. The *advice* was wrong wherever the attribute stood: what
reaches this branch is an unbounded scan, and what bounds a scan is `max N`.
The *attribute* was not wrong, only undefined -- decision 0039 gives it a
meaning, and it is the one this block originally reached for. `[size = N]`
pins a member's footprint while its extent expression goes on saying how much
of it is meaningful, so `opts` can be a fixed 1500 bytes with `hdr.length`
still bounding its content and `recs` and `trailer` keeping their absolute
offsets. See 26.123.

Also emit machine-readable diagnostics (`--diagnostics=json`) so the advisor,
editors, and CI can consume them without parsing prose.

---

### 17.0a `import`, and what it brings

`import "other.situ";` splices the named file's declarations into the
importing one, before any whole-schema check runs. Four decisions, each taken
because the alternative is an ambiguity rather than because it is tidier:

- **Relative to the importing file**, the way `#include "..."` is. There is no
  search path, so which file an import names does not depend on how situc was
  invoked -- a search path makes that a property of the invocation, which is
  exactly what 17.0 refuses to leave open.
- **`import std "std/kernels.situ";` reads from where situ installed its own
  schemas**, which is the other half of that rule rather than an exception to
  it. 17.0's objection is to a search *path* -- a list, where
  "which of these won?" has no visible answer. This is one directory, found
  the way `bin/situc` finds its own package, so an import still names exactly
  one file. What it depends on is which situ is installed, and that is the
  point: a consumer describing a JSON-based format should not have to write
  `../../../usr/share/situc/std/kernels.situ` into a schema that then compiles
  on one machine. `situc --print-std-dir` prints the directory, for a build
  system that needs the path outside a schema.

  **The root is what HOLDS the schema directories rather than one of them**, so
  `<prefix>/share/situc` mirrors this tree entry for entry and one path names
  the same file in both -- `import std "example/ipv4/ipv4.situ"` compiles here
  and against an installed situ, unchanged. It costs a `std/` in the spelling
  of a `std/` file, which is the price of the mirror and is worth revisiting
  when the directories are named.

  **Neither form falls back to the other**, which is what makes the second
  spelling worth having rather than a convenience. A fallback would mean that
  dropping a file beside your own silently changes which file an existing
  import names -- the shadowing hazard `#include "..."` has, and the reason C
  keeps `<...>` separate. `std` is a soft keyword read the way `at` is, so no
  schema using it as a name stops parsing, and it is a word rather than angle
  brackets because 0006 settles that for this tree and because `<kernels.situ>`
  lexes as five tokens the LSP and the unparser would both have to learn to
  reassemble.
- **Flat.** Nothing is renamed and nothing is qualified: an imported
  `codec aes_gcm_128` is `aes_gcm_128` here. Two declarations reaching one
  name are refused by `check_unique_declarations`, which has caught that since
  it was written and needed nothing new to catch it across files.
- **Transitive**, because a file's imports are expanded before its
  declarations are handed back. A consumer cannot be asked to know what its
  dependency needs, which is what makes a library of contracts usable at all.
- **Once per compilation**, keyed on the resolved absolute path. A diamond --
  two imports that both import a third -- contributes the third once. Without
  that, a flat namespace would make every diamond a redefinition.
- **Declarations, not directives.** The four above are about things that have
  NAMES, and a directive names nothing: it is a claim about the file it is
  written in. `endian` and `bit_order` scope a struct positionally within its
  own source and stop at that source's edge; `encoding` and `whitespace` are
  resolved as each file is parsed and always did. `target` and `strictness`
  are the artifact's rather than a struct's -- one compilation has one target
  -- so the root file's holds and an imported file stating a different one is
  refused, naming both. Agreement is not refused.

  This is stated because it was not, and four directives rode in on the word
  "declaration": a file with no `endian` inherited the last imported one and
  compiled, which is 17.0's "situ never guesses a byte order" answered by a
  line the importing file never wrote. 26.295 has the measurements.

A cycle stops rather than recursing: the second visit contributes nothing,
which is the same mechanism the diamond uses and needs no separate rule.

A schema parsed from a *string* has no directory to resolve against, and says
so rather than falling back to the working directory. That is why `parse` is
split: `parse_decls` reads declarations, `imports.expand` splices, and
`Parser.finish` runs the checks over the whole thing. Checking a file whose
imported types have not arrived would refuse names that are about to exist.

**Three workarounds went with it**, and they were the honest half of not
having this. `check_types_resolve` stepped aside entirely when a schema
imported, because a missing name might legitimately live in the imported file;
the solver carried a note saying import resolution was not implemented; and
the codec lookup carried the same note, added only days before. All three were
dead the moment `expand` ran before the checks -- there is no `ImportDirective`
left in the schema by then -- and dead code that claims to handle a case is
worse than none.

## 18. The advisor

This is the differentiator. The compiler helps designers make protocols *less
dynamic*.

### 18.1 The capability map

`situc map schema.situ` emits the full capability vector for every field and
region, in a stable, diffable text format. `--format=json` for tooling.

**Commit the map to the repository.** `situc map --check` compares against the
committed `*.situ.map` and fails if it differs, exactly as a snapshot test
would. This makes capability regressions appear as a reviewable diff at the
moment of editing rather than as a performance surprise months later. The
committed map doubles as the protocol documentation that projects always want
and never have.

### 18.2 Suggestion catalog with cost model

Suggestions are mechanical and each carries a cost. Report typical and
worst-case separately -- embedded designers size static buffers off the worst
case.

| Suggestion | Trigger | Typical yield |
|---|---|---|
| move variable-length fields toward the tail | dynamic member with static members after it | highest-yield single change; everything before stays absolute |
| replace varint with fixed width | bounded varint field | if `max = 1500`, varint costs 2 bytes for most of the range anyway; fixed `u16` is free and restores fixed offsets |
| pin an unbounded region's max | `size = Unbounded` | makes the region statically allocatable |
| pin a length the schema's own field decides | bounded member whose length comes from an earlier field | everything behind it returns to absolute addressing and the member itself stops shifting; costs padding every short frame out to the pinned length |
| equalize variant arm sizes | variant with unequal arms | costs padding to the largest arm; restores static offsets after the variant |
| count a `while` run | run of fixed-size elements ended by a condition | `access` returns from `Sequential` to `Random` for the one or two bytes of a count |
| reorder to fill alignment holes | unaligned members with padding present | zero cost |
| group covered fields contiguously | scattered `authenticated` regions | one tag over one range instead of several; fewer recomputations |
| move a mutable field out of tag coverage | frequent mutation of a covered field | eliminates tag recomputation per mutation |
| convert `tlv` to `positional` for known-common tags | hot tags in a TLV region | O(1) access instead of O(n) scan |
| widen a bit-packed field to whole bytes | bit-packed fields sharing a byte | one field out of the run regains `atomic`, a byte address and a direct representation, for the bytes it takes |
| widen a short tag | a tag under 8 bytes no codec size or `[truncated]` speaks for | a guess passes once in 2^64 tries rather than 2^(8 x width) |
| widen a short nonce | a nonce under 8 bytes under a codec stating no `nonce_bytes` | 2^64 messages under one key before a nonce repeats |
| name a region's nonce | a codec stating `nonce_bytes`, over a region naming no `nonce =` | the width held to the codec, the ordering checked, the nonce in the wire signature |
| widen a time that runs out | an instant of a fixed unit on a dated epoch whose field ends before 2200 (`i32` Unix seconds, NTP's `u32`) | the field reaches past 2200, at the narrowest width that does; a `caller` clock and a duration are left alone (26.1165) |

Three of those triggers are not decidable from a schema and are implemented as
what the compiler can actually supply:

- **"frequent mutation of a covered field"** -- a schema does not say which
  fields are hot. The advisor reports one suggestion per tag rather than one
  per field, listing the candidates and pricing a write in bytes
  re-authenticated, and leaves the choice of which are frequent to the person
  who knows. A field inside a sealed region is not a candidate at all: moving
  it out of coverage means taking it out of the seal.
- **"unaligned members with padding present"** -- triggered off the weakening
  the lattice already recorded, because `Aligned(1)` is a weakened align axis
  even though its base is not `Unaligned`, and the rule that noticed is the one
  that knows.
- **"bit-packed fields sharing a byte"** -- the same question as the one above
  it, asked of a byte rather than a tag: the fields in a packed run share the
  byte, so their costs do not add -- lifting one field out of eight flags
  costs a byte and lifting all eight costs seven -- and the schema does not
  say which of them is written on a hot path. So the advisor reports one
  suggestion per run, lists the candidates, prices the lift, and leaves the
  choice to the person who knows. A `reserved` run of bits is not a
  candidate: nothing writes it.

And two of the three rows added at 26.824 carry a condition that is decidable
and that the row's one line cannot hold:

- **A driven length whose driver declares no bound** cannot be told to pin at
  its maximum, because that maximum is the driver's whole type range -- 2^32-1
  bytes for a `u32` length, and 2^64-1 for `sqlite`'s `payload_size`. Naming
  it would be 26.163's defect in another form: a number the compiler accepts
  and nobody can use. So the suggestion asks for `[max = N]` on the driver
  first and prices the pin as unchosen, which is 29 of the corpus's 50 driven
  members.
- **A `while` run over a variable-size element gains nothing from a count.**
  The count says how many elements there are and still nothing about where any
  of them is, because each element's own length decides where the next begins,
  so `access` does not move. Six of the corpus's eight `while` runs are that
  shape and the rule is silent on them; `while (...) max N`, which the
  propagation row names first, is what they have instead.

`situc advise schema.situ` runs the catalog and prints ranked suggestions, and
exits 0 whatever it finds: a suggestion is advice about a design rather than a
verdict on one, and a build that failed on advice would teach people to stop
reading it. `situc diff` is the opposite -- it exits non-zero on a regression,
because that is what makes it useful in CI.
`situc explain message.recs[].value` prints one field's full vector plus the
blame chain for every axis that is not at its strongest value.

### 18.3 Revision diff

`situc diff old.situ new.situ` reports capability regressions and improvements
between two schema revisions: fields that lost in-place mutability, size bounds
that grew, canonicity that was lost. Intended for code review and CI.

**It is a cost linter and not a compatibility one**, and the difference is
worth stating here as well as in 19: the two questions are asked by different
people about the same edit. This one answers "does it still cost what it
cost". `situc wire` answers "can a deployed peer still read it" (19.3).

The clearest way to see that they are different orderings: moving a field out
of an authenticated region is an **improvement** here, and correctly so --
a field with no tag over it is cheaper to write. It is also a security
regression. Both readings are true of the same edit, which is why one tool
cannot serve both.

---

## 19. Schema evolution

Situ has no field numbers, so evolution must be explicit. This is the one place
where protobuf's design bought something real, and the replacement must be
deliberate rather than accidental.

### 19.1 The model

1. **Version is a field, not metadata.** Schemas that need to evolve carry an
   explicit version discriminant and use `variant` to select the layout.
2. **Old revisions are kept in the schema**, not deleted. Two ways, and the
   first is the one to reach for:

   - `[since = N]` on a member, for the case that is almost all of them: the
     format only ever gained fields at the end. Append-only is enforced rather
     than reviewed for, and every member keeps a static offset. See 19.4.
   - `variant` on the version field, where a revision genuinely re-laid the
     bytes rather than extending them:

```situ
variant body switch (hdr.version) {
    case 1: BodyV1 v1;
    case 2: BodyV2 v2;
    default: error;
}
```

3. **Three compatibilities, and they are not one question.** Saying a revision
   is "compatible" without saying which is how the word stops meaning
   anything:

   | | asks | who finds out |
   |---|---|---|
   | **wire** | can a new sender talk to an old receiver? | deployed peers, silently |
   | **API** | does code calling the accessors still compile? | the build |
   | **cost** | does it still cost what it cost? | performance, at scale |

   `situc diff` answers the third and part of the second. It was described
   here as the compatibility linter, which it is not, and the gap is not
   academic: flipping `endian big` to `endian little` changes every byte on
   the wire and `diff` reports "No capability change"; swapping two `u16`
   members reports zero regressions and exits 0.

   Worst, moving a field *out* of an authenticated region -- a security
   regression -- is reported as an **improvement**, because `Uncovered`
   genuinely ranks stronger than `Covered`: a field with no tag over it is
   cheaper to write. The lattice is right about cost. The mistake was reading
   a cost ordering as a compatibility ordering.

4. **`situc wire` is the compatibility linter**, and it answers the first
   question. See 19.3.
5. **Never silently accept unknown versions.** `default: error` is required
   under strict mode.

Explicitly rejected alternative: unknown-field retention. It is what makes
canonical encoding impossible (Section 3) and it is a malleability surface in
an authenticated protocol.

**The generator's output is not versioned, and that is a position rather than
an omission.** An adopter evaluating situ asked for the intended answer -- a
version marker in the generated header, a stability policy for output across
releases -- on the reasoning that every serious adopter reaches the question
and each inventing a different answer is how a generated-code ecosystem goes
bad. The answer is that there is nothing to version.

situc's job is to model the format as it actually is. Generated accessors are
therefore either **right or wrong** about the bytes, and a version number on
them would describe which release produced a wrong answer rather than making
it right. A schema that says what the format does yields accessors that agree
with the format; regenerate with a later situc and they agree with it still.
Where output does change between releases, either the earlier one was wrong --
in which case the fix is the point, and pinning to it is pinning to a defect
-- or the format description changed, which is `situc wire`'s question and is
answered there.

This is also the reason a compatibility promise about output would be
dishonest: it would be a promise that a future situc will keep reproducing a
byte layout regardless of whether that layout is correct.

**What situ owes the user instead is contradiction.** We cannot protect
anybody from a schema that misdescribes reality -- a wrong directive produces
wrong accessors, and no amount of versioning changes that. What we can do is
generate enough independent ways of looking at the same claim that a wrong one
*collides with something*: the capability map against the accessors
(`gen-checks`), the accessors against arbitrary bytes (`gen-fuzz`), the four
backends against each other, and -- 26.61 -- the accessors against a
third-party implementation of the same format. A contradiction is a solution
in progress. A version number is neither.

### 19.2 Importing `.proto`

`situc import-proto foo.proto -o foo.situ` produces a Situ schema describing the
protobuf *wire format* for those messages, in the style of Section 9.7. It is a
transpiler to a description of an encoding, not an attempt to preserve protobuf
semantics.

Translates mechanically:

- `message` -> `struct` containing a `tlv` region
- field numbers and types -> `known` entries with the correct wire type
- `repeated` -> `duplicate_tags = allowed`
- `enum` -> `enum` with `default = pass` (protobuf semantics) and a warning
- nested messages -> nested `tlv` with `prefixed(pb_varint)` sizing
- `oneof` -> `variant`, with a note that the "at most one set" invariant is a
  semantic constraint the layout cannot enforce

Does **not** translate, and must be reported rather than silently dropped:

- `map<K,V>` -- unordered, non-canonical, and its entry encoding is an
  implementation detail; emit an error with the recommendation to model it as
  `repeated` entries explicitly
- `Any`, `Struct`, `Value` and other reflection-dependent well-known types
- proto3's absent-versus-zero indistinguishability for scalars, which is a
  semantic property with no layout expression
- service and RPC definitions, which are out of scope entirely
- groups (wire types 3 and 4)
- field-number-based evolution semantics; the generated schema is a snapshot of
  one revision, and Section 19.1 versioning applies from then on

**The importer must emit a fidelity report** listing every construct it could
not represent, with the source location in the `.proto` and the reason. An
importer that silently produces a plausible-looking schema is worse than no
importer, because the user will trust it. Exit non-zero if anything in the
not-translated list appears, unless `--accept-lossy` is given.

Direction is one-way. There is no `.situ` to `.proto` export and there should
never be one; Situ can express layouts protobuf cannot represent.

---

### 19.3 The wire signature

`situc wire` emits the byte-level contract, and it is committed beside the
schema as `NAME.situ.wire` and checked. Same argument as the capability map
(18.1): the failure should be a red diff at the moment somebody edits the
schema. The stakes are higher here -- a capability regression is a performance
surprise, and a wire break is a message a deployed peer cannot read, on a
machine nobody can recompile.

```
struct udp_header size=8
  @0x0000   2         u16        source_port  big
  @0x0002   2         u16        destination_port  big
  @0x0004   2         u16        length  big min=8
  @0x0006   2         u16        checksum  big
```

**No capabilities appear in it.** Mixing the two would produce a signature
that churns whenever something gets faster, which teaches people to skim the
diff -- and skimming this diff is the failure mode it exists to prevent.

**It is positional, not nominal.** Position carries identity (section 4), so a
name is not on the wire at all; the signature records names only so a
comparison can say *which* member moved.

`situc wire --check` classifies what changed rather than printing a textual
diff, because the categories are not equally alarming:

| | meaning |
|---|---|
| **BREAKING** | a deployed peer misreads these bytes |
| **COVERAGE** | what a tag authenticates changed -- peers agree on the bytes and disagree on the tag, and if the region shrank the new build authenticates *less* |
| backward-compatible | a new receiver reads what an old sender produces; an old receiver may refuse what a new sender produces |
| forward-compatible | an old receiver reads what a new sender produces |
| api-only | the bytes are unchanged; calling code has to be edited |

Three of these are things `situc diff` gets wrong, and each was checked before
this was written rather than assumed:

- Flipping `endian big` to `endian little` rewrites every message and leaves
  every capability vector identical. `diff` reports "No capability change".
- Swapping two `u16` members reports zero regressions and exits 0.
- Moving a field *out* of an authenticated region is reported as an
  **improvement**, twice.

**Two directions, named separately.** Tightening a constraint keeps old
*senders* working and may make a new receiver reject them; loosening does the
reverse. Calling either "compatible" without saying which is how the word
stops meaning anything.

**What the bytes are, versus which of them are allowed.** A changed `max`
narrows the set both sides agree is valid, so old and new still read the same
number and one may refuse it -- compatible in one direction. A changed byte
order means the same bytes are a different number, which no agreement about
ranges helps with. The first version of this reported a byte-order flip as a
relaxed constraint, putting the same break twice in the reassuring half of the
output.

**A permutation is not a rename.** Swapping two members of equal width leaves
every byte where it was, so on the wire it is literally two renames -- which
is exactly why it needs its own finding. The names did not change; what moved
is the meaning attached to each position, and an old receiver reads each under
the other's name. Reported as a rename it would have looked cosmetic, which is
the most dangerous thing this file could do.

**Appending is not assumed safe.** An old receiver sized its buffer from the
old contract, and whether it ignores trailing bytes or rejects the message as
overlong is a property of that receiver which situ does not know. It is
reported rather than waved through.

**Adding an enum member** is free under `default = pass` and breaking under
`default = error` -- which is the default (8.7), so the common case is the
surprising one. The two schemas differ by one word and could not differ more
in a deployment.

**A variant is labelled by its path from the struct listing it** (format
v4, 2026-11-26). A struct's own variant is its name, `body switch: kind`; one
inside a nested struct is `body.as_object.body switch: next`, and its arms
name their type as a struct's own always did. v3 used the bare name, so
json's `value` listed three blocks headed `body switch:`, and `--check`,
keyed by the label, kept the last of each and compared `as_elements` with
`as_number` -- BREAKING, for a change of nothing. Nested arms named no type,
so swapping one for another struct of the same size left the file
unchanged. Labelling by the inner struct's name instead was rejected: a
struct used twice (cbor's four `form`s, under four arms) would still
collide. A nested tlv or indexed region is labelled the same way; no
measured contract has one. A v3 file is read through `_qualified_from_v3`,
matching variant blocks in order where each old label is the new one's
last step, so a consumer's committed contract reads as the format notice
alone: measured over all 63 contracts here, fuzznet's 73 and openmlx4's.

### 19.4 More than one version in one file

`[since = N]` says a member arrived in version N, and `[version = f]` on the
struct says which member carries it:

```situ
struct msg [version = ver] {
	u8   ver;
	u16  length;
	u32  flags [since = 2];
	u16  extra [since = 3];
}
```

**One rule carries the whole construct: the versions across a struct's members
never decrease.** That is append-only, said structurally rather than reviewed
for. Situ has no field numbers -- position carries identity (section 4) -- so
a member inserted before an existing one moves every byte after it and every
deployed peer misreads the message. `situc wire` catches that after the fact;
here it is refused, because a schema that says "this arrived in v2" is making
a compatibility claim and the claim has to be true.

Two things follow, and they are worth stating together because they sound
contradictory:

- **Every member keeps a static offset.** Append-only means nothing before a
  versioned member can move, so `flags` is at `0x03` in every message that has
  it. The map says `AbsoluteStatic(0x03)`, not `Dynamic`.
- **The struct's extent is a range.** `size=3..9`: v1 is three bytes, v3 is
  nine. What varies is not where the members are but how many of them are
  there.

**A versioned member is `stage = ParseTime`.** Whether the bytes are present
is a value in the data, so nothing can reach them before the version field has
been read -- which is the same shape as the stage gate of 14.3, one axis
weaker.

**A field that is not there is not a field that is wrong.** `validate` reads
the version first and skips a `[since]` member the message does not carry,
rather than checking it and finding zeros. That is a check about *presence*
gating a check about *value*, and it needs the struct's version member to be
nameable at runtime -- which is why the packed image carries a table of them
(26.91) and not merely each member's `since`. Because offsets are static the
rest costs nothing: nothing moves, only the count of members present varies.
**And a member the version says is carried has to be in the frame**: a
version-3 message one byte short of its version-3 field is malformed, not
old, and `validate` answers BOUNDS for it as the accessor does (26.746).

**The accessor reports rather than guesses, in both directions.** There is no
value to return when the field is not there, and one that handed back whatever
follows would return another member's bytes or another message's. Writing is
worse: those bytes land past the end of the older message, in whatever the
caller's buffer holds next. One build reads a v1, v2 and v3 message and
refuses exactly the fields each does not carry.

| | reads | writes |
|---|---|---|
| C | `situ_err_t x_get(view, T *out)` | `situ_err_t x_set(view, T)` |
| C++ | `[[nodiscard]] err x(T &out)` | `[[nodiscard]] err set_x(T)` |
| Python | property raising `VersionError` | setter raising `VersionError` |
| Rust | `Result<T>` | `Result<()>` |

`VersionError` is its own class in Python rather than a `ConstraintError`,
because the remedy differs in kind: a constraint failure means the message is
malformed, and this means the message is fine and older than the field. A
caller handling the two alike would reject a peer it is meant to interoperate
with.

**A version field with nothing versioned yet is fine.** It is the ordinary
first revision of an extensible format, and refusing it would force the
attribute into the same commit as the first new member -- the commit where its
absence matters least and its presence is noisiest.

**19.3 knows about this.** Appending a member is normally reported as
*probably* safe, because an old receiver sized its buffer from the old
contract and situ cannot know whether it ignores trailing bytes or rejects the
message as overlong. Appending one behind a `[since]` is *provably* safe: the
old receiver reads the version field and knows the bytes are not its own,
which its own schema said before the edit existed. The two read differently in
the verdict, and they should -- otherwise the construct that makes extension
safe still reports as a risk, and a reviewer learns to wave the category
through.

## 20. Code generation

### 20.1 Backends

**situ targets every language its users write in.** The schema describes the
bytes; what a caller reaches them from is not the schema's business. The
backends are planned in order of how many people need them, not of how
pleasant they are to write:

1. **C (C11)** -- done. Target is embedded: no allocation, no libc dependency
   beyond `<stdint.h>` and `<string.h>`, no recursion, bounded stack, no VLAs,
   MISRA-friendly where it does not conflict with clarity.
2. **C++ (C++17)** -- done. The largest population after C, and the one that
   can express parts of the lattice C cannot: a span carries its length, an
   error is `[[nodiscard]]`, and the stage gate is a type with no public
   constructor rather than a convention.
3. **Python (3.11+)** -- done. Reaches people who would otherwise not describe
   their format at all. It enforces the least of the lattice, which is a fact
   to state rather than a reason to skip it.
4. **Rust (2021)** -- done. Expresses the capability system most naturally of
   all: view invalidation is the borrow checker, so the generation counter the
   C runtime carries is not needed; a gate cannot be constructed outside the
   open that verifies it; and `Result` is `#[must_use]`, so an ignored error
   does not compile.
5. And after those, whatever the users are writing.

**"Expect it to expose places the C backend papered over" was right, and not
only of Rust.** Every backend after the first has found something in the ones
before it, and the pattern is consistent enough to plan for (invariant 13):

- C++ found that the count expression asked for a fixed offset before asking
  what kind of field it was, so a text-encoded length was refused as
  unsupported. C had the same bug and had declared a gap that was not real.
- Python found that the readable form of a delimiter -- `` `"\r\n"` ``, which
  is how a specification writes it -- cannot be embedded in generated source
  as it stands, because it holds both backslashes and double quotes.
- Rust found that its own `validate` omitted the delimited case, which is a
  bug no amount of reading the emitted text would show, because the bug was
  the absence of text.

Which is why each backend is finished by *running* the same worked example
through it and comparing bytes, rather than by inspecting what it emitted.

**Codecs have one implementation, and it is the C one.** Accessors are native
to every target -- they are shifts and offsets, and there is no algorithm to
get wrong -- but a codec is a real algorithm, and one that is correct beats
four that are each nearly correct. Every other backend binds the C
implementation through its own FFI. A per-language plugin slot is
*specified* for a native implementation where somebody eventually wants one,
and has never been built: `impl crc32 derived for rust;` is 0017's syntax and
the parser refuses the qualifier. This document and 0017 both said it
"exists ... and is empty" until 2026-09-04, when `git log -S"derived for"`
found no commit in the history that ever carried it. See
`doc/decision/0017-codec-implementation-sourcing.md`, which also records what
this costs -- generated Rust, C++ and Python that uses a codec links the C
runtime, so "vendors trivially with no dependencies" stays true of situ's
output only for the C target.

**A backend implements the features it can and reports the rest.** No language
expresses all thirteen axes; C already enforces several by convention and a
runtime check where Rust would enforce them in the type system, and Python will
manage fewer still. That is a fact about the language, and the way situ handles
facts is to state them. A backend that cannot enforce an axis says so in the
generated code and in the capability map -- it does not quietly emit an
accessor that looks like the C one and guarantees less. This is invariant 5
applied to backends rather than to requirements: never silently downgrade.

**Two readers per field, and the difference is not stylistic.** A field whose
bytes may not decode -- a text number, a varint -- gets a *lax* reader that
cannot fail and a *strict* one that returns an error. The lax one answers zero
for bytes it cannot decode; the strict one refuses them. Which is called is
decided by what the caller is doing rather than by taste:

- **Size and offset expressions call the lax one.** A length is needed to
  place the next member whether or not the field parsed, and a chain that
  refuses mid-way places nothing after it.
- **`validate` calls the strict one.** A field that is meant to be a number
  and is not is a malformed message, and that is exactly what `validate` is
  for.

Stated here because it is easy to build only one and not notice: the walker
had only the strict reader and called messages malformed that every backend
reads to the end -- once for text numbers, once for varints, and once more for
a truncated varint's *length* (26.92, 26.94). Three instances of one omission
in two sections. A backend that emits `_get` should ask itself what its
`_value` does.

### 20.2 Generated C API shape

Per schema, emit `<name>.h` and `<name>.c`.

Naming: `<prefix>_<namespace>_<Type>_<field>_get`, `_set`, `_view`. The prefix
defaults to `situ` and stacks *outside* any namespace the schema declares, so
`--prefix` prefixes rather than replaces. Generated types carry `_t`, which
keeps them clear of the accessor namespace.

Two constructs whose paths flatten to one C identifier are an error naming
both, because the flattening is not injective -- `A.b_c` and `A_b.c` reach the
same name -- and the alternative is a redefinition error in generated code with
no schema location in it (`doc/decision/0013-identifier-conventions.md`).

Principles:

- **Views are values, not pointers.** A view is a small struct
  `{ uint8_t *base; uint32_t limit; uint32_t generation; }` passed by value.
  No allocation, no lifetime management.
- **Field access within a view compiles to `base + K`.** Verify this in tests
  by inspecting generated code for constant offsets.
- **Errors are return codes**, never `errno`, never longjmp. A single
  `situ_err_t` enum with distinct codes per failure class: bounds, constraint,
  version, tag, stage, stale, truncated, checksum, depth.
  `test_the_failure_classes_match_the_runtimes`
  holds this list to `runtime/c/situ.h` and holds the other three runtimes to
  it as well -- a class C can report and Rust cannot is a condition a Rust
  consumer has no way to express, and `truncated` had to be added to four
  runtimes by hand to find that out.
- **`checksum` is not `tag`.** A tag that fails to verify is a hostile or
  corrupt message and a caller should treat it as an attack; a checksum
  mismatch is corruption or truncation, and a receiver that logs the two the
  same way reports a disk error as an attack (0053). The same distinction
  `stage` already draws against `tag`, one step further out.
- **`truncated` is not `bounds`.** The bytes so far are a valid prefix and more
  are needed, which a stream reader sees on every partial read; bounds means a
  read went outside the buffer, which is a bug or an attack. A receiver that
  cannot tell them apart treats normal progress as hostile.
- **An accessor whose extent comes from the data bounds itself.** The
  amortised frame check (above) covers offsets the frame is known to contain,
  and a length read from a field is not one: the message chooses it. Such an
  accessor returns what is *there*, and `validate` reports that the message
  claimed more. Invariants 41 and 42, and section 26.27 for how it was found.
- **Getters for `MemoryIdentical` fields may return by value or by pointer;
  getters for `ValueConverted` fields return by value only.** A pointer into a
  byte-swapped field is a bug waiting to happen; do not offer one.
- **Setters exist only where `mutate` permits.** Where it does not, the header
  carries a comment naming the reason and the requirement that would have to
  change. A user grepping for a missing setter must find the explanation in the
  generated header itself, not only in the compiler output.
- **Emit size constants**: `SITU_<STRUCT>_SIZE_MIN`, `_SIZE_MAX`,
  `_SIZE_FIXED` (when applicable) as `#define`s so callers can size static
  buffers without running the compiler.
- **`SITU_CHECKED`** compile-time flag enables bounds checks, generation
  checks, and constraint validation; release builds compile them out. The
  checked and unchecked builds must be ABI-compatible.
- **Build with LTO if speed matters, and with
  `-ffunction-sections -fdata-sections -Wl,--gc-sections` if size does.** The
  runtime's `situ_view_sub` lives in `situ.c`, so every element of a walk is a
  call across a translation unit without it. Measured on a forty-one element
  run, walked two thousand times: C 9.8ms to 7.2ms and C++ 8.5ms to 5.2ms,
  which is where C++ meets Rust -- a single crate has no such boundary.

  For size, the same flags in the other direction: nearly everything situ
  emits is `static inline` in the header and costs nothing when unused -- 31 to 40 functions per schema
  across the worked examples. What is left is `validate`, which is out-of-line
  because it is large, and those *do* survive into a binary that never calls
  them: measured at four symbols and 648 bytes on `example/message`. situ has
  no way to fix this from the generator side and had never said so.

### 20.3 Additional generated artifacts

These are cheap once the layout solver exists and they carry outsized practical
value:

| Artifact | Command | Why |
|---|---|---|
| golden-vector tests | `situc gen-tests` | schema + hex vectors -> self-checking C test cases (26.977); the only reliable way to know a layout change broke the wire format |
| capability conformance | `situc gen-checks` | schema alone -> self-checking C test cases holding the accessors to what the map claims, and every layer rung the schema reaches to what that rung promises; a map the generated code contradicts is worse than no map |
| fuzz harness | `situc gen-fuzz` | libFuzzer/AFL entry point per parseable struct; parse safety is the top risk in a protocol parser |
| byte-layout diagram | `situc doc --format=ascii` | RFC-style packet diagrams straight from the schema; what protocol documentation always needs |
| Wireshark dissector | `situc gen-dissector` | debugging an encrypted protocol without one is painful; large practical payoff. Lua rather than a C plugin, for the ABI reason in `doc/decision/0021-dissector-language.md` |
| wire signature | `situc wire` | Section 19.3 |
| capability map | `situc map` | Section 18.1 |

**Framing.** Every parseable struct also gets `<name>_required(data, have,
need)`: given a prefix, is a whole message here, and if not how many bytes are
needed? `SITU_OK` with the total, or `SITU_ERR_TRUNCATED` with a lower bound.

It is the extent computed defensively -- the extent function assumes its bytes
are present because a walk has already bounds-checked the frame, and this one
is called on a prefix. The case it exists for is the one every hand-written
framing loop gets wrong: a `u16` length read from one byte that has arrived and
one that has not is a guess, and the guess sizes the next read.

`SITU_ERR_TRUNCATED` is its own code rather than `SITU_ERR_BOUNDS`. A stream
reader gets it on every partial read; bounds means a read went outside the
buffer, which is a bug or an attack, and conflating them makes a receiver treat
normal progress as hostile.

All four backends emit it, and the shape of the answer is each language's:
`situ_err_t` with an out-parameter in C and C++, a `TruncatedError` carrying
`needed` in Python, and a `Framing { Complete(n), Need(n) }` enum in Rust --
`Result<usize>` would have to drop one of the two numbers or smuggle it
through the error, and a caller needs both: one to consume, one to size the
next read.

Two shapes are declined, each saying so where the function would have been: a
`[remaining]` tail, because it ends where the view ends and how long one is is
the transport's answer rather than the message's; and a struct whose complete
form can be zero bytes, because then every buffer already holds one.

A run used to be a third, and the reason was sound: the walk that finds a
run's terminator stops just as readily at the end of what has arrived, and
nothing it emits distinguishes the two. What it missed is that the *element*
does. A run is framed one element at a time, through the element's own
`required` -- the same question one level down -- so a run is frameable exactly
when its element is, which is what `traverse.frameable` answers. It was worth
chasing: the refusal was honest, and next to it a `while` run was reaching the
ordinary path and reporting complete messages from bytes that were nothing of
the kind (26.31).

It also inherits whatever a backend cannot measure, and declining is the right
answer rather than a second limitation: a framing function that skipped the
member it could not measure would report a total short by exactly that member.

Writing that down is what got the two remaining gaps closed. C++, Python and
Rust all declined a length field sitting behind a variable-length member --
there is no constant to read it at, and its own accessor knows where it is, so
the fix was to call it. And all three treated a *constant*-sized array as
data-sized, because `u8 id[DEVICE_ID_BYTES]` sets `sized_by` as well; they
looked for a field of that name and dropped the member. The honest question is
whether the *data* decides, which `array_count` answers, and it lives in
`traverse.classify` where all three ask it (invariant 43).

**Every one of these declines rather than guesses**, and says so in the file it
writes. A generated artifact that quietly omits a member is indistinguishable
from one that never had it, so each refusal names the member and the reason:

- `gen-checks` stops asserting offsets at a member whose reach the data
  decides, and the generated comment says which member and why. It used to
  place the members after a `while` run as though the run held one element,
  which is a confident assertion about an offset the accessor walks straight
  past.
- `gen-dissector` emits a Lua comment where it cannot compute an extent, in
  the position the member would have occupied.
- `doc` reports *how* a variable member's length is decided rather than a
  number: `to ":"`, `[len]`, `by form`, `while form == 0`. It used to print a
  variant's `size_bits` -- the smallest arm, so "0 bytes" -- in a column where
  everything else says where the member ends.

That last one is the general shape of this class of bug, and it has now
appeared four times: a true number, answering a question nobody asked, in a
place where a reader will take it for the answer to the one they did.

---

## 21. CLI surface

```
situc build   <schema>            generate code [--materialize] (26.30)
                                  [--owned] fixed-size C structs and a
                                  decode that copies into them (26.69)
                                  [--single-file] python with the runtime
                                  inlined, stdlib imports only (26.70)
situc map     <schema>            emit capability map
situc map --check <schema>        compare against committed map, fail on diff
situc gen-checks <schema>         tests holding the accessors to the map
situc gen-derived <schema>        implementations from kernel descriptions
situc gen-tamper <schema>         the harness that watches a tag's gate refuse
situc advise  <schema>            ranked design suggestions with costs
situc explain <schema> <path>     one struct or field's capability vector
                                  and its blame chains
situc diff    <old> <new>         capability changes between revisions
situc wire    <schema>            the byte-level contract [--check] (19.3)
situc verify  <schema> <vectors>  do real bytes conform? generates nothing
situc verify  <schema> --trace <file>
                                  do recorded register accesses keep the
                                  registers' access modes (26.1274) and
                                  the schema's `sequence`s? (26.1265)
situc identify -s <schema>... <file>...
                                  which format each file is, and how sure
                                  [--magic | --mime | --c] (26.1124)
situc pack    <schema>            the packed layout image a walker reads
                                  [-o FILE] [--metadata] [--coverage] (26.33)
situc doc     <schema>            byte-layout diagrams and a field reference
                                  [--format=ascii|markdown] [--out DIR]
situc gen-tests   <schema> <vectors>
situc gen-fuzz    <schema>
situc gen-dissector <schema>      Wireshark dissector in Lua [--out DIR]
situc lsp                         language server over stdio (26.19)
situc dump-ast <schema>           debugging aid, phase 1 deliverable
situc gen-codec-tests <schema>    property tests from codec signatures
situc import-proto <proto> -o <schema>   [--accept-lossy]
situc import-svd <svd> -o <schema>       CMSIS-SVD registers (26.1266)
                                         [--accept-lossy]
situc import-ksy <ksy> -o <schema>       Kaitai Struct (26.1320)
                                         [--accept-lossy]
situc gen-svd <schema> [--out DIR]       the registers as CMSIS-SVD (26.1269)
```

Three global flags: `--diagnostics=text|json`; `--version`, which prints the
string in `situc/__init__.py` -- the same one the Debian packaging reads, so a
package and the binary inside it cannot claim different versions; and
`--print-std-dir`, which prints the directory `import std "..."` reads from.
That last one is the answer outside a schema to the question `import std`
answers inside one, for a build system that wants to depend on a shipped
schema or hand it to a tool that is not situc. It exits non-zero with a
diagnostic where the directory cannot be found, rather than printing nothing
and exiting 0 -- which a shell would read as an empty path and use. `--out`,
`--target` and `--prefix=NAME` belong to the subcommands that take them,
which is not the same thing and was written here as though it were. Those
that take `--target` do not accept the same set: `build`, `gen-tests`,
`gen-checks`, `gen-fuzz` and `gen-tamper` take `c|cpp|python|rust`
(`gen-tamper` defaulting to `c`, 26.1256), `gen-derived` takes
`c|rust|python`, and `gen-dissector` takes none, emitting Lua.
There is no `--strict`; it was listed for a while and never existed.

`build --linked FILE=PREFIX` (C, repeatable; fuzznet, inbox
20261121T0400Z): the types FILE's compilation declares -- its own imports
included -- are emitted by FILE's own unit, generated with PREFIX. This unit
includes that header and names those types' functions under PREFIX, so a
schema importing another for a `[holds]` or a nested member carries none of
its code; fuzznet's contact request went from 4412 bytes of text to 482 and
from 8500 header lines to 550. What the other unit does not offer -- a
struct's `_extent`, which a unit emits only where it walks one -- is emitted
here, under this unit's prefix. Names are rewritten in one place,
`names.ident`, while such a build runs; without `--linked` the output is
byte-identical. The other backends refuse it: they import a module, use a
crate path or include a header already.

`--out` names a **directory** in nine subcommands and a **file** in three,
and this line said `--out=DIR` flatly until somebody passed a directory to
`pack` and got `IsADirectoryError`. The three that want a file are `pack`,
`import-proto` and `import-svd`, each producing a single artifact rather
than a set, and the parser already marks them: they are exactly the three
that also accept `-o`.
That correlation was there before it was written down, and
`test_a_short_out_flag_marks_a_file` now holds it, so a subcommand gaining
one meaning without the other fails rather than surprising a reader.

`test_the_cli_section_lists_every_command` holds this block to the parser, for
the reason section 0 gives: this list had drifted, and so had 11.3, and a
surface a reader is expected to type from is worth a check rather than a
promise.

---

### 21.1 The generator version is a contract, stated where it binds

An adopter commits the generated sources and treats situc as a build-time
tool, which raises the question every serious one reaches
(`suggestion/netcfgd.md`): when the sources are regenerated, what promises
that the same schema means the same bytes?

Three parts, the first now mechanical:

- **Every generated file names its generator.** The banner reads
  `Generated by situc 1.01 from x.situ`, with the version from the same
  `VERSION` file the package and `situc --version` read, build number
  included. A regeneration under a different situc is therefore a visible diff
  line, not a silent substitution -- the reviewer sees the generator moved even
  when nothing else did -- and `CHANGELOG.md` says what that changes (26.1407).
- **The wire signature is the compatibility oracle, not the generator
  version.** Two situc versions may emit different code for one schema;
  what must not change unnoticed is what the bytes mean, and that is what
  the committed `.situ.wire` diff answers. `situc diff` compares
  capability; the wire file compares contract. A generator upgrade that
  moves neither is a refactor of the emitted text.
- **Output stability is promised per wire signature, not per byte of
  code.** The emitted text may improve between versions; the committed
  copy pins what a given tree builds against, and regenerating is a
  reviewed change like any other. A guarantee of byte-stable output across
  versions would freeze every emitter bug, and nobody is served by that.

## 22. Testing strategy

| Layer | Tool | What |
|---|---|---|
| compiler unit | pytest | lexer, parser, expression intervals, lattice meet, propagation table |
| propagation table | pytest, table-driven | one test per row of the 11.3 table; this is the highest-value test suite in the project |
| requirement discharge | pytest | every predicate in Section 16, passing and failing, with expected blame chain |
| canonicity | pytest | one test per source of non-canonicity in 14.4 |
| codegen golden | pytest + file compare | generated C compared against committed expected output |
| capability conformance | generated C suite | the accessors are held to the map they were generated beside: a field must occupy exactly the bytes claimed, a write must move nothing else, a constraint must refuse what it forbids. Generated from the schema alone, so it costs nothing to run over every example and a new construct is covered the day it lands |
| the layer ladder, rungs 3 to 5 | generated C suite | the same suite, extended past the accessors: a relation's predicate accepts a matching pair and refuses a mismatched one, a framing reader fed a byte at a time yields exactly the messages that were in the stream and nothing from a partial one, and a conversation table matches a reply to its request, forgets it, and refuses one nobody asked for. Each rung emits both cases or neither, because a predicate that accepts everything passes the positive alone. Rung 6 is not here: `drive` owns I/O, and a suite built out of buffers cannot execute it |
| the layer ladder, in four backends | pytest + each toolchain | every rung's output *run* rather than compiled. This was `-fsyntax-only` for C++ and `--crate-type lib` for Rust, neither of which links or executes anything, so rungs 3 to 6 were checked in four backends and executed in one. A driver is given its clock as a parameter, so a retransmission follows from the number passed to `step` rather than from how long the test took |
| bounds that name a sibling | pytest + cc | `[max = chunks - 1]` is checked against a message in hand, so the bound is read rather than folded, and the test moves the field it names to prove it: a folded bound passes "3 of 4 accepted" and "4 of 4 refused" and fails only when `chunks` becomes 8. The widening refusal is checked in both directions, because a guard that refused every sibling bound would satisfy the first half and take the feature with it |
| generated code behavior | hand-written C suites | compile generated C and exercise it, with the checks and runner the generated suites carry (`situ_check.h`, written from `selfcheck.py`) |
| offset constancy | C suite + disassembly check | verify view field access compiles to constant offsets |
| round-trip | pytest + hex vectors | parse then re-emit must be byte-identical for canonical schemas |
| fuzz | libFuzzer + ASan | `make fuzz` builds every generated harness with `-fsanitize=fuzzer,address` and runs each for `FUZZ_SECONDS`. Not part of `make test`: minutes rather than seconds, and a compiler `test` does not need. The suite still compiles every harness and smoke-runs it on eight inputs from `/dev/urandom`, which catches a harness that stopped running and reaches nothing else -- a length field is a 1-in-2^16 guess |
| codec properties | generated C suite | every declared property of every codec gets the cheap falsifying test from 13.1's table, generated from the signature. Both tiers: a tier-1 `impl extern` through 13.2a's ABI, and a derived one through the pair its kernel emits. A decoder is also handed bytes no encoder produced, with the output capacity set to the input count and a guard immediately behind it -- the round-trip tests feed a decoder only its own encoder's output, which is the one input class it is guaranteed to handle, and every buffer they declare has 1792 bytes of slack behind it (26.826, 26.827) |
| codec properties, sanitized | `make test-codec-san` | the same two suites under `-fsanitize=address,undefined`. The guard above catches a write past the capacity with no sanitizer at all, which is why it is a guard; a read past the INPUT it cannot see, the input sitting inside a `SITU_CODEC_MAX_INPUT` array. ASan redzones that array, so the hostile sweeps reach `MAX_INPUT` exactly: at any shorter length there is slack ASan cannot tell from legitimate use. Not part of `make test`, for `make fuzz`'s reason -- it needs a compiler `test` does not |
| diagnostics | pytest | snapshot-test the exact diagnostic text; regressions in message quality are real regressions |
| backend agreement | pytest + each toolchain | every backend's output compiled and compared against the C on the same buffer, field by field. Four backends that disagreed would mean a schema means four things, and this is the only test that would notice |
| backend agreement, hostile input | pytest + all four toolchains | the same question about bytes nobody meant to send, over every schema: the drivers are generated from the layout (`situc/codegen/differ.py`), so what is asked of one backend is asked of all four, and the answers are diffed. The well-formed comparison above cannot see a backend that differs only on a malformed message, which is where all four differed (26.27) |
| every example, in every backend | pytest + each toolchain | each worked example generated *and compiled* -- C since phase 4, the other three only recently, which is how three C++ examples and two Rust ones came to be broken with the suite green. Generating is not compiling, and the examples are the schemas anyone reads |
| compiler mutation | by hand, recorded in 26.13a | deliberate bugs in the generator, judged by what a *user's* suite catches rather than situ's own. Not automated: choosing the mutation is the work, and a mutation nobody thought of is the gap that survives |
| test mutation | by hand, at the point of writing | a probe that walks generated code is run once against a deliberately wrong expectation, to find out whether it is a test or a compile check. Three of mine were the latter -- `-fsyntax-only`, a `main` nobody executed, an `assert!` in an unrun binary -- and each passed identically before and after the fix it was written for (invariant 35) |
| the emitted Lua | lua5.4 | parsed for every schema, and four dissected over chosen packets: a UDP header, an IPv4 header with its bit-packed first row, a DNS name walked label by label, and an HTTP request line found by scanning, with offsets and values compared against the layout the accessors come from. Beyond those four, every dissector in the tree is run over random bytes and what it showed is diffed against the walker's own `listing` -- a third kind of check, and the reason this row understated itself for as long as it did |
| one list of schemas | pytest | five places answered "which schemas are there" and each had its own glob. They read one list now, except where a narrower one is deliberate and says so |
| every schema is built | pytest | `test/generated/Makefile` names the schemas it compiles, checks and fuzzes, by hand, and it is the third answer in this repository to "which schemas are there". A schema left out of it is one whose generated C nothing in the build ever runs -- the shape that let `edges.situ` go unbuilt in C++ for weeks |
| the emitted C and C++ comments | doxygen | run over every schema's headers in both languages, and its XML read back: the capability vector must arrive against the accessor it describes, and a reason for an accessor that does *not* exist must not be attached to whatever declaration follows it |

**Every artifact is now run the way its consumer runs it.** The language server
was the last one that was not: its tests drove `Server` in process over
`BytesIO`, which exercises the framing and none of what a subprocess adds --
the subcommand, binary-mode streams, and whether a reply is flushed before the
server blocks on the next request. An editor that gets no diagnostics because
they are sitting in a buffer sees a server that does not work. `situc lsp` is
launched as a process now, talked to over real pipes, and its diagnostics read
back.

**What the suite does not do**, stated because a reader would otherwise assume
it: no Wireshark runs here, so nothing proves Wireshark *accepts* a generated
plugin. Everything short of that now happens -- `luac -p` parses every
dissector this repository can generate, and four of them are executed over real
packet bytes through the Wireshark stub in `test/lua/dissect.lua`, which
reports what each dissector showed and where. And the aarch64 big-endian target
is compile-only; only the little-endian one runs under emulation.

**A green run reports what was installed as much as what was checked.** The
gates shrink quietly as tooling goes missing, and every intermediate state
prints the same `rc=0` as the full one. Measured on one machine as packages
arrived, with no line of the tree changing between the first figure and the
last: the suite went from 3354 passed and 130 skipped to 3449 and 36,
`cross-test` went from printing `skipped` for both aarch64 legs to running
them, and `make typecheck` went from ten errors to clean. So the number worth
reading out of a run is the skip count, not the exit status.

**The gates disagree about what an absent tool means, and the disagreement is
right.** `make test` skips and says which tool was missing, which is 26.61's
rule working; `cross-test` prints `skipped (...)` and exits zero, the same
choice. `make typecheck` refuses to run at all. That is not the inconsistency
it looks like. A skipped test still reports honestly on what it did not do,
whereas an unresolvable import makes the module `Any` -- so mypy would check
`test/unit/oracles.py` against nothing and call it clean, which is a vacuous
pass rather than a declined one, and the one failure mode this project treats
as worse than a red result.

**Configuring around it was measured rather than argued.**
`ignore_missing_imports` for the two modules silences the import errors and
then reports the `type: ignore` comments they needed as unused, an `Any` module
raising no `attr-defined` for them to suppress: a machine without the libraries
still fails, with two errors instead of eight. Silencing those as well needs
`warn_unused_ignores` off for the file, which withdraws a real check on every
machine, including the ones that have the libraries, to accommodate the ones
that do not. Excluding the file was rejected for the same reason as the `Any`
-- it reports success over something nobody checked. So the requirement stays
and only the diagnosis changed: `typecheck` now names the module it needs and
points at the different answer `make test` gives, instead of emitting ten mypy
errors that read as defects in the code.

**What a fully non-vacuous run needs**, beyond a C compiler and Python: lua5.4
for the dissectors, pymodbus and paho-mqtt as importable libraries, tshark,
protoc and sqlite3 as commands, aarch64-linux-gnu-gcc and qemu-aarch64 for the
two cross legs, and clang with libFuzzer for `make fuzz`. A run without them is
still worth having. It is just smaller than its exit status suggests, and
nothing in it says so except the skips.

**The failure that produced this note skipped nowhere it should have.**
`test_a_dns_name_is_walked_label_by_label` reached `dissect` with no `skipif`
where its eight siblings carried one, so a machine without Lua got a red result
about the machine wearing the costume of a defect in the dissector. The guard
and the thing it guards are maintained by hand and nothing checks that they
agree -- which is the same shape as a schema left out of the generated
Makefile, one row above.

**Performance is measured and never asserted.** `tool/bench.py` builds a
driver in each backend and reports what the offset cache of 26.30 costs and
saves; nothing in the suite holds a wall-clock number, because a threshold
loose enough to pass on every machine holds nothing and a tight one fails on
somebody else's laptop. What the suite does hold is that the two accessor
families agree about where a member starts, which is the property a wrong
index would break.

Implementation language for `situc`: **Python 3.11+, standard library only**,
with full type annotations checked by mypy in strict mode. The floor is stated
twice -- here and as mypy's `python_version` -- and was false for six phases:
one f-string in the C++ backend split an expression across lines, which is PEP
701 and therefore 3.12, and the machine this was written on runs 3.13.
`ast.parse(feature_version=...)` does not catch that, PEP 701 being a tokenizer
change, so `test_every_module_parses_at_the_declared_floor` runs a real
interpreter of the declared version over every module and skips where that
version is not installed. It found the f-string the day it was written, in
generated-code terms: a vendored toolchain on the version this promises would
have failed to import. Rationale: the
compiler is a symbolic solver and a text generator, both of which Python does
well; no dependencies means the toolchain vendors trivially into an embedded
build environment; and rewriting in Rust later is a known, bounded option once
the semantics are settled. Do not add a dependency without recording a decision.

---

## 23. Repository layout

```
situ/
  README.md                   what situ is, in a page: the pitch, a worked
                              schema, the commands, and what the suite needs
  CMakeLists.txt              the CMake entry point, beside the Makefile, and
                              `situ_generate()` for a consuming build
  project.md                  this document
  bin/
    situc                     the command: a launcher that finds its own
                              package, in the tree or under an install prefix
  doc/
    decision/                append-only numbered decision records
    grammar.ebnf              extracted, kept in sync with Section 7
    capability-axes.md        normative axis definitions
  situc/                      the compiler; Python 3.11+, stdlib only, mypy strict
    __init__.py
    __main__.py               so `python3 -m situc` works
    lexer.py
    parser.py
    imports.py                `import` resolution: relative to the importing
                              file, flat namespace, transitive, and once per
                              compilation whatever the path taken to it
    ast.py
    unparse.py                an expression back to schema source, for the
                              places a fact has to survive as text: a `while`
                              condition a backend rewrites over its own
                              getters, and a `case` value in a comment
    wellformed.py             whole-schema checks: duplicate names, unresolvable
                              types, recursion, constant/attribute collision
    types.py                  scalar type table: integers, floats, fixed point, BCD
    expr.py                   expression evaluation and interval arithmetic
    layout.py                 the layout solver
    capability.py             axes, lattice, meet
    propagate.py              the 11.3 table, data-driven
    resolve.py                the seam joining layout to the table
    layers.py                 the layer ladder of decision 0032: which rung a
                              schema needs, which members need storage rung 1
                              cannot give, and the two scalars the capability
                              map carries. Shared because three callers wanted
                              one answer (26.99)
    relation.py               what a cross-message relation means, once: the
                              walk from a path to the getter that reads it,
                              and which comparisons are expressible at all.
                              Shared so the four backends cannot disagree
                              about whether a schema compiles (26.95)
    timespec.py               what time a member holds (26.1165): its unit as
                              a reduced fraction of a second or a month, its
                              epoch and the scale it counts in
    sequence.py               a trace of register accesses held to the
                              schema's `sequence`s, for `verify --trace`
                              (26.1265)
    tlv_write.py              a TLV tag's encoder, derived from `tag_decode`:
                              which parts a writer is handed, which it
                              recomputes, and which `known` items it can be
                              named for (26.1255)
    traverse.py               the struct walk every backend and artifact shares:
                              which entries are a struct's own members, which
                              bytes a placement occupies, and -- the part that
                              had to be learned three times -- the order to ask
                              what kind of member it is. Also whether a struct
                              can be measured from its own bytes at all, and
                              what it measures: four backends worked that out
                              separately and none of them agreed (invariant 34)
    invariant.py              which right-hand sides an `invariant` may have
                              (16.1), and the walk over one -- the leaves are
                              each backend's and the rest is the language's
    names.py                  the shape of a schema fact, with the spelling
                              left to the caller: how a delimiter reads, which
                              field names an expression rewrites, and which of
                              C's operators a target spells differently. The
                              last of those is here because the difficulty is
                              an ordering -- `!=` before `!` -- and Python and
                              Lua would otherwise get it right separately
    wire.py                   the byte-level contract and its comparison; 19.3
    verify.py                 do these bytes conform? the schema used as a
                              specification, generating nothing; 26.67
    identify.py               how a file is recognised as a format: an
                              `identify` compiled to fixed-offset tests,
                              judged in named levels, and magic(5) (26.1124)
    pack.py                   the packed layout image and its expression
                              bytecode, for a walker to read; emits only,
                              never walks; 26.33
    requirements.py           predicate evaluation and discharge
    registry_defaults.py      a registry's defaults, each held to be a cell
                              of its type through the in-memory Python
                              accessors; 0070, 26.1090
    namespaces.py             `::` qualification and `--prefix`; decision 0012
    capmap.py                 capability map construction
    chars.py                  `[chars]`: a class's bytes, its canonical
                              spelling and the table every reader checks;
                              26.1099
    diagnostics.py            diagnostic construction, blame chains, rendering
    dump.py, unparse.py       `dump-ast` and round-tripping
    advise.py                 suggestion catalog and cost model; phase 9
    revision.py               `situc diff`: capability *cost* between two
                              revisions. Not compatibility: see 18.3 and 19.3
                              for why those are different questions
    kernels.py                property signatures derived from kernel
                              descriptions; phase 12
    proto.py                  the `.proto` importer; phase 13
    svd.py                    CMSIS-SVD in (26.1266) and out (26.1269)
    ksy.py                    Kaitai Struct in (26.1320), and the YAML
                              subset its `.ksy` files are written in
    doc.py                    `situc doc`: RFC-style diagrams and a field table
    dissector.py              `situc gen-dissector`: a Wireshark dissector in
                              Lua (decision 0021), over the same traversal the
                              code backends use -- only the reads are Lua's
    lsp.py                    `situc lsp`: diagnostics, hover, symbols, code
                              actions and definitions, over JSON-RPC on stdio
    codegen/
      differ.py               drivers that print what a schema says about a
                              buffer, in all four languages, so the answers can
                              be diffed. Four emitters in one file because what
                              has to agree is their output
      tamper.py               the tamper harness in C++, Rust and Python,
                              for a verifier written in that language (26.1256)
      register_action.py      the word a `w1c` clear, a set or a trigger
                              writes, each other field left alone (26.1270)
      c/                      emit, checks, vectors, fuzz harnesses, codec
                              tests, derived codec implementations, MMIO
      cpp/                    the second backend: emit, and the naming rule C++
                              adds to decision 0013 -- a member may not be
                              called what its class is called (decision 0025)
      python/                 the third
      rust/                   the fourth
    cli.py
  runtime/                    one per backend, and each is thin: the arithmetic
                              lives once, in C
    c/
      situ.h                  views, bounds, generation, bit access, varints,
                              BCD, checksums, text validation, sign extension
      situ.c
      Makefile                self-contained; `cd runtime/c && make` works
    cpp/
      situ.hpp                a header over situ.h, whose functions are already
                              `extern "C"`. Adds a span, scoped errors and the
                              `situ::rt` namespace so generated code may use
                              `situ` without colliding
    python/
      situ_runtime.py         views over `memoryview`, and the generation check
                              of 12.3 -- the one place Python is stronger than
                              release-build C
    rust/
      situ_rt.rs              `no_std`, allocation-free. Invalidation is the
                              borrow checker, so no generation is carried
  std/
    codecs.situ               signatures for the standard codecs, hand written
    kernels.situ              the same codes as kernel descriptions, so the
                              derivation can be checked against the declaration
  .github/
    workflows/
      check.yml               `make check` on a machine nobody configured.
                              Installs every toolchain the suite would
                              otherwise skip, and asserts the skip count --
                              a runner with none of them reports green over
                              a fraction of the tests (26.83)
  editor/
    document.py               one message, placed and read: the core of
                              decision 0034, which the CLI, the TUI and the
                              GUI all drive and none of them duplicates
    text.py                   opening a document and rendering one as lines,
                              shared by the two frontends that want text
  gui/                        situ-edit-gui, the Qt Widgets frontend of 0034
                              (qmake; --tui through qtty/).
                              Drives `situ-edit --format json` and `--put`
                              across a process boundary and holds no editing
                              or display rule (26.1113); its own build
                              (`make gui`), because it is the one part of
                              situ needing more than Python
  editor/view.py              what every frontend shows: heading, rows,
                              trailer, and how a typed value is put
  walker/                     the interpreter: a packed image, walked over
                              bytes. A second program, never imported by
                              `situc` -- decision 0026, amended (26.81)
    image.py                  the sections, read back
    vm.py                     the section 10 bytecode, evaluated
    walk.py                   offsets, sizes and reads over a buffer
    report.py                 the differ's listing, for the fifth column
    dialect.py                where two images of one format part ways:
                              `situ-walk dialect` (0071)
  tool/
    style_gate.py             the formatting enforcer; `make style`, and
                              `make lint` as an alias. Copied verbatim from
                              the shared source, so a fix belongs there
                              rather than here. Superseded
                              `lint_conventions.py` (26.68)
    hooks/
      commit-msg              the message check, installed by `make hooks`.
                              In the tree so it is reviewable and survives a
                              clone; the copy that runs is untracked
    bench.py                  what the offset cache costs and saves, in all
                              four backends. Not a test and not in the suite:
                              a wall-clock number is the machine's, so 26.30
                              records the machine beside it
    sweep.py                  every composition of constructs the language
                              admits, through four backends. Not in the suite
                              either -- the whole space is minutes -- and
                              `test_composed_schemas` runs a fixed sample of
                              it on every commit (26.50)
  test/
    unit/                     compiler tests (pytest), one file per module
    generated/                C tests over generated C
    cross/                    behavioural checks on aarch64 under emulation
    golden/                   pinned diagnostic text; message quality is the
                              product, so a regression in it is a regression
    propagation/              the 11.3 table's own fixtures
    lua/                      a stub of the Wireshark API, big enough to run a
                              generated dissector over real bytes and report
                              what it showed (26.14)
    schema/                  five schemas. header.situ is example 5.1;
                              lenient.situ, native.situ and padded.situ each
                              isolate a construct nothing else in the tree
                              sets -- `strictness = lenient`, `endian native`
                              at the widths nothing else reaches, `pad_to(n)`;
                              and edges.situ holds constructs no protocol here
                              uses, which exists so their generated code runs
                              at all
  example/                   one directory per protocol, name matching its
                              `.situ` file, each with at least one `require`.
                              A `<name>.vectors` beside a schema is bytes
                              some other implementation wrote, and `gen-tests`
                              turns it into a C suite (26.35)
```

Every example is parsed by the test suite, and every buildable one has a
committed `.situ.map` that the suite regenerates and compares. An example
marked `// STATUS: needs phase N.` is asserted to be *rejected*, naming a phase
no later than N; those pin the phase-gating behaviour and go live as phases
land.

### 23.1 Decision records

Append-only, in `doc/decision/`. A decision goes here when the reasoning
would otherwise be lost -- when the obvious reading of this document is not
what the code does, or when an alternative was rejected for a reason worth
keeping. They are referenced from the sections they bear on. There are 58, 0001
through 0058 with no gaps; the table below lists 0001 to 0022, and the
rest are cited by number from the sections they belong to rather than
from here.

| # | Decision |
|---|---|
| 0001 | `situc` is written in Python 3.11+, standard library only |
| 0002 | GNU Make only; CMake deferred |
| 0003 | Tabs for indent in every language, including Python; no autoformatter |
| 0004 | aarch64 is a compile-only target |
| 0005 | Widths that are a whole number of bytes are byte-aligned scalars |
| 0006 | `[` is disambiguated by the closed attribute vocabulary |
| 0007 | aarch64 is behaviourally tested under emulation |
| 0008 | Slack needs no field in the view; the limit already carries it |
| 0009 | `coded(C) { ... }` is the general transform region |
| 0010 | Regions and tags may be named, and default to their keyword |
| 0011 | Nested tag coverage recomputes innermost first |
| 0012 | Namespaces are blocks, one level deep, qualified with `::` |
| 0013 | Identifier casing is the author's, and collisions are the compiler's |
| 0014 | `endian` and `bit_order` are positional, and `native` is the C compiler's |
| 0015 | What a register adds to a struct, and what it does not |
| 0016 | A composed expansion may carry both a ratio and an addend |
| 0017 | One codec implementation, in C, with a per-language plugin slot |
| 0018 | `ratio_padded(a, b)`, for codes that emit whole groups |
| 0019 | What a codec must be before it may seal |
| 0020 | The lattice models delimiter-framed data |
| 0021 | The generated dissector is Lua, not a C plugin |
| 0022 | Accessor families, and what actually purges the unused ones |

0004 and 0007 look contradictory and are not. 0004 made aarch64 compile-only
and deferred a revisit; 0007 closes that revisit once user-mode emulation was
available. Both stay, because the record of why the weaker position was taken
first is part of what a decision log is for.

## 24. Build system

Both CMake and GNU Make, as separate and independently usable entry points --
`make` and `cmake -B build` each build the runtime and install the same five
things under a prefix.

That sentence was here for a long time before either half of it was true of
CMake: `git log --all` had never seen a `CMakeLists.txt`, and nothing checked.
`test/unit/test_cmake.py` is the check now, and it holds the three claims
worth holding -- the top-level build installs what `make install` installs, the
runtime builds standalone the way every sub-project here must, and
`situ_generate()` turns a schema into a library target in a consuming project,
with the schema a dependency of what reads it. Writing it found something else
again, which is the entry below.

- Sub-projects (compiler, runtime, generated-code tests) must be fully
  self-contained. The parent injects values via environment export for Make and
  via cache variables for CMake. **No shared include files between
  sub-projects.**
- Beware the GNU Make built-in defaults. `CC=cc`, `AR=ar` and `LD=ld` are all
  defined by Make itself, so `?=` never fires for any of them and a cross build
  silently uses the host tools while reporting success. Use `$(origin ...)` on
  each to distinguish a built-in default from an explicit user choice:

  ```make
  ifeq ($(origin CC),default)
  CC := $(CROSS_COMPILE)gcc
  endif
  ```

  A parent that compiles nothing should export a toolchain variable only when
  `origin` shows the user actually chose it; exporting unconditionally pushes
  the host tools into every sub-project's environment and defeats their own
  `CROSS_COMPILE` handling.
- Cross-compilation must work out of the box for aarch64; the generated code
  and runtime must build clean for a Cortex-A55 target with
  `-Wall -Wextra -Werror -Wconversion -Wsign-conversion`.

The top-level entry points:

```
make            build the C runtime
make test       pytest and the generated C, which is the fast one to run
                while working
make check      style, typecheck, lint, test, cross-test: what has to pass
                before a commit
make bench      what the offset cache costs, in all four backends (26.30)
make cross      aarch64 build of the runtime
make cross-test generated accessors run on aarch64 under emulation
make install    situc, the runtime and its header under PREFIX
make deb        situc and libsitu-dev .deb packages, into build/deb
make deb-check  build them, unpack into a scratch root, and compile a schema
                through the installed compiler against the installed runtime
make help       everything else

cmake -B build && cmake --build build && cmake --install build
```

Cross-compiling under CMake goes through `-DCMAKE_TOOLCHAIN_FILE` rather than
`CROSS_COMPILE`: a build system's users know its own convention, and a second
one invented here would be a third thing to keep in sync.

What a consuming project wants is not to build situ but to *run* it, so the
CMake side carries `situ_generate(name SCHEMA path TARGET c)`. A schema becomes
a static library target with the generated directory on its include path, and
the schema is a dependency of it -- editing the schema rebuilds what reads it,
which is the one thing checking generated code into a repository gets wrong.

`situc` itself is `bin/situc`: a launcher that finds its own package, works in
place or symlinked into a PATH directory, and works again from
`<prefix>/lib/situc` once installed. It is not a console entry point, because
generating one needs an installer and the requirement below rules that out.
`python3 -m situc` and `python3 -m situc.cli` both still work.

`pytest` and `mypy` come from the system (`python3-pytest`, `python3-mypy`) and
are used only to check the compiler. `situc` itself must run from a bare
interpreter with nothing installed, which is what makes the toolchain vendor
into an embedded build environment (Section 22).

**`fmake` builds this tree too, and the README says so, which makes it a
claim worth re-measuring.** `project-attribution` asks that a README showing
`make` show `fmake` beside it, so README lines 211 and 1630 offer

    python3 ~/src/fmake/fmake    # libsitu.a and situ-walk-c

Verified end to end 2026-11-02 against fmake `9d1aaaa`, from a
`git archive HEAD` export -- which is the case the README describes, a fresh
clone -- rather than from this working tree: exit 0, no refusals, both
artifacts produced, `situ-walk-c` printing its usage and `libsitu.a` holding
six defined symbols.

**A dry run cannot verify that claim, and says so itself.** `fmake -C . -n`
exits 0 over this tree and prints, twice, that it has not closed the link
sets and resolves no libraries -- "the lines above are the plan a build would
start from, not a claim that it finishes". So a re-check with `-n` passes
without testing what the README promises. It is the right instrument for one
narrower question, whether fmake still *refuses* the tree, because it writes
nothing: measured, `git status --porcelain` is unchanged across a dry run.
For the README's claim, build the export and look for the two artifacts.

For a window before `9d1aaaa` that line did refuse, and **nothing in this
tree was wrong**: `dh_install` leaves a copy of every corpus schema under
both `debian/tmp/` and `debian/situc/`, `.gitignore` names both and
`git check-ignore` agreed, and fmake filtered its source set by gitignore
while its schema walk did not ask -- so two ignored copies of `bmp.situ`
read as a collision. Reported from fmake 2026-11-02 and 2026-11-03 and
recorded there as its section 562, with a minimal fixture and a control
holding that two TRACKED schemas which collide still refuse. It is here only
so that a reader who meets the old report does not come looking in this
tree.

**Every C build is `-Os -pedantic-errors`, run from anywhere** (2026-11-23,
from claude-guidelines inbox 20261123T1244Z). `runtime/c`, `test/generated`
and `test/cross` each defaulted to `-O2` when run directly, so a suite run
there had never seen the code that ships; and the root's CFLAGS, exported
to them, lacked the `-pedantic-errors` they state, so a run from the root
compiled the generated code without it. All four now say both, and `make
test-c` and `make cross-test` pass with them.

**And a package build keeps them** (2026-11-25, claude-guidelines' `make
deb` pass). Everything sat in `CFLAGS ?=`, which an environment `CFLAGS`
replaces whole, so the two ways of building the package were both wrong:
`dpkg-buildpackage` run directly -- as any Debian builder runs it -- gave
dpkg's line alone, no `-std`, no warnings, `-O2`; `make deb` exported this
tree's `CFLAGS` into it, so dh, which fills in only what is unset, added
none of the hardening. Now each of the four Makefiles keeps what the code
requires in `REQUIRED_CFLAGS` (and the root and `test/generated` the
section collection in `REQUIRED_LDFLAGS`), `CFLAGS` is only `-Os -g`,
`runtime/c` -- the shipped library -- also takes `CPPFLAGS` for
`_FORTIFY_SOURCE`, `deb` calls dpkg-buildpackage without the exported
`CFLAGS` and `LDFLAGS`, and `debian/rules` appends `-Os` so it wins over
dpkg's `-O2`. Proved against the previous commit: every compile and link
line from the root (202 under `make -n -B`, 196 run by `test-c`) has the
same flags as before; `test/generated` and `test/cross` run alone gain the
section flags they always had from the root; both package builds compile
`situ.c` with the required set, dpkg's hardening and a final `-Os`; and
`test-c` passes compiled with exactly that set.

**And so does the window** (2026-11-25). qmake writes a Makefile that
reads no `CPPFLAGS`, `CXXFLAGS` or `LDFLAGS`, so `situ-edit-gui` and the
qtty it links shipped with none of Debian's hardening and no `-g`, and the
`-dbgsym` package held no debug information (lintian
`debug-file-with-no-debug-symbols`). The root Makefile now hands qmake
`$(CPPFLAGS) $(CXXFLAGS)` with `-O` filtered out, and `$(LDFLAGS)`, added
to what the `.pro` files say. A `CXXFLAGS` on the command line is refused:
it would reach the generated Makefile and replace its whole line, `-Os`,
`-fPIC` and every `-D` with it. The flags are a stamp,
`$(BUILD_DIR)/gui/flags.stamp`, and a change cleans what the old ones
compiled, since an object does not depend on the flags that built it.
Proved against `d4cebc5c`: a plain `make gui` runs the same 41 compiler,
moc, rcc, archive and link lines; in the package the 28 compiles and
qmake's two `moc_predefs.h` runs gain exactly dpkg's set and lose nothing,
and the link gains
`-Wl,-z,relro`; the shipped binary carries `__stack_chk_fail` and the
`_chk` functions, its debug file 4.8 MB of DWARF, lintian is clean, and it
is 6% larger (653,168 to 694,128 bytes). A second `make gui` writes no
file, a changed `CXXFLAGS` cleans and recompiles all 28 sources, and
`make -n` cleans nothing.

**And a second `make deb` compiles nothing** (2026-11-25, the holder's
standard for every packaging tree). `dpkg-buildpackage` without `-nc`
first ran `debian/rules clean`, which is `distclean`, so every package was
compiled from nothing, the previous packages deleted with `build/`, and a
`make` after it compiled the window again. Now `deb` runs
`dpkg-buildpackage -nc`, after removing two pieces of debhelper state the
skipped clean used to: `debian/debhelper-build-stamp`, without which dh
skips the build step outright, and `debian/.debhelper`, where `dh_strip`
collects each build's debug file and `dh_prep` never empties it -- with
`-nc` alone `situ-edit-gui-dbgsym` held four debug files after four
builds, three of them for binaries long gone. Not `dh_clean`, which also
deletes every `*.orig`, `*.rej` and `*~` in the tree. And the package
builds in its own tree, `build-deb/` (`DEB_BUILD_DIR`, which `make clean`
removes once it is a relative path holding nothing tracked): `debian/rules`
hands `BUILD_ROOT` to every make it runs, so dpkg's flags and a plain
build's never share an object. Measured in scratch clones, compiler
invocations for `make` and `make gui`, `make deb`, `make` and `make gui`,
`make deb`, `make deb`: 29, 29, 28, 29, 29 before, 29, 29, 0, 0, 0 after.
An edit to `situ.c` and to the window reaches the package with exactly
those two compiles, the `-dbgsym` holds one debug file matching the
shipped binary's build-id, lintian is clean, and the four packages carry
the same files and control fields as before. `install` and `install-gui`
depend on what they install, so here the stamp alone would not have
shipped a stale binary -- a `-nc` build that kept it skipped
`dh_auto_build` and still packaged the edit -- but the next install target
might not. A from-clean package is `make clean deb`.

**And a bare `dpkg-buildpackage` keeps `build/`** (2026-11-26, the same
fault bbq-predictor and apt-emerge had). `make deb` passes `-nc`;
Debian's builders and anybody typing the command do not, and with no
`override_dh_auto_clean` dh ran this Makefile's `distclean` -- `rm -rf`
of the whole build root, the plain build and every package collected in
it. `debian/rules` now runs `deb-clean`, the guarded removal of
`DEB_BUILD_DIR` that `clean` used to hold inline and now depends on,
plus the `__pycache__` and `.pytest_cache` sweep `distclean` did, since
`dpkg-source -b` puts a cache into the source tarball when one is there.
Measured in a scratch clone, compiler invocations for `make`, `make
gui`, `make deb`, `make deb`, `make`, `make gui`, an edit, `make deb`,
`make`: 1, 28, 29, 0, 0, 0, 1, 1; a bare `dpkg-buildpackage` then
rebuilt `build-deb` alone and a file planted under `build/` survived it;
the window carries `_chk` imports and one debug file named for its
build-id; lintian shows nothing above info.

### 24.1 Packaging

`make deb` produces three packages. `situc` and `libsitu-dev` are two
because they do not have the same architecture. `situc` is Python and is
`Architecture: all`; `libsitu.a` is compiled objects and is not. One package
would have to claim the narrower of the two, which would make the schema
compiler uninstallable on every machine it was not built on -- for a tool
whose whole purpose is generating code for targets other than the build host,
exactly the wrong way round. They are independent as well: a build machine
wants the compiler and no runtime, and a target wants the header and no
compiler, so neither depends on the other and `situc` depends on nothing but
`python3`. The third, `situ-edit-gui`, is the Qt window: compiled, and
depending on the `situc` of the same version, whose tools it runs. Its
debug symbols come out as `situ-edit-gui-dbgsym`.

Built by `dpkg-buildpackage -b` driving `debian/rules`, which is `dh` with
the build and install steps pointed at this Makefile. `dh_auto_install` runs
`make install` and `make install-gui` into `debian/tmp`, so the packages
contain exactly what the install rules produce, and a packaging bug and an
install bug cannot be different bugs. Each package's `debian/*.install`
claims its files, and anything the install rules write that no package
claims stops the build (`dh_missing`, failing by default at compat 13)
rather than being quietly left out. It was `dpkg-deb --build` over a staged
tree until `d9438023`; `packaging/README.md` keeps what that build was for,
and the question it leaves open -- whether a packaging step wanting
`debhelper` is the same problem section 24 raises about `pip`.

**`make deb-check` is the part that matters.** Packages that build are not
packages that work: it unpacks them into a scratch root and compiles a schema
through the installed `situc` against the installed `situ.h`, which is the
whole claim the first two make. No root, and nothing touching the machine's
own `/usr`.

The version is the `VERSION` file at the root. `situc --version` reads it,
and `make version-check`, which `make deb` runs first, refuses a build where the top of `debian/changelog` names another. `test/unit/test_packaging.py`
holds `debian/control` to the tree without building anything; `lintian` is
clean on all four packages.

**The maintainer is a placeholder, `situ maintainers
<noreply@example.invalid>`**, in `debian/control`'s `Maintainer` and the
`debian/changelog` trailer, which keeps the repository from carrying an
identity nobody agreed to. Nothing on the command line overrides it: the
`DEB_MAINTAINER` this section once told a build to pass belonged to the
`dpkg-deb` build, was read by nothing after `d9438023`, and is gone. A
package built for anyone else to install needs those two lines changed by
the copyright holder -- and the licence paragraph below read first, because
until that is settled the packages are not distributable whatever the
control file says.

**There is no licence in this tree**, and `packaging/copyright` says so rather
than choosing one: no `LICENSE` file, no licence field in `pyproject.toml`, and
the default in that situation is that no rights are granted. The packages are
therefore built for local evaluation and are not distributable as they stand.
That is a decision for whoever owns the project, and the packaging records the
gap instead of papering over it.

## 25. Conventions

**The long form is `code-style.md` at the repo root**, which carries these
rules in detail along with the schema identifier rules and the decision
references. This section is the brief.

### 25.-1 A keyword that lands, lands in the README too

**Set by the copyright holder 2026-09-17.** The README is where the
language is described to somebody who has not read this file, so a
construct that exists and is not in it is a construct nobody outside the
tree can find.

So: **adding, renaming or removing a keyword or an attribute is not done
until the README says so.** Concretely, in the same commit as the change --

- the construct or declaration tables in *The language* gain, lose or
  rename their row;
- an attribute gains a row in *Attributes, requirements and invariants*
  where its placement rule is the interesting part;
- a construct with a shape worth seeing gets the few lines of schema that
  show it, beside the ones already there.

**The README carries no progress section.** It had one, *Recent
additions*, sorting features into built, half built and not yet built, and
it was the part that rotted: 0051 sat under "not yet built" while all six
descriptions carried it, and 0050's entry said `parameter` was not built on
the day it was. A section describing a STATE is stale by construction, and
the holder made that a rule for every README on 2026-10-29
(`harmonization.md`, citing this one). State lives in section 26 and in the
log. Removing it found one keyword, `preamble`, that only it named; it has
a row in the construct table now.

### 25.0 Commits come in two parts, and that is deliberate

A finding lands as **two commits**: the work, and then a `fold:` commit
carrying the section 26 entry and any invariants it produced. This is the
practice the whole of section 26 is written by, and the history is full of
the pairs.

**It diverges from the standing rule that documentation rides along with the
code commit it describes, and the divergence is settled rather than
accidental.** It was raised and decided on 2026-08-04; what follows is the
reasoning, recorded so it is not relitigated.

The fold is not documentation *about* the work. It is the finding -- what
broke, which of the four backends were wrong and in what different ways, what
the shape of the defect turned out to be, and what invariant now holds. It is
routinely longer than the diff that provoked it, and it is the part with the
longer useful life: 26.59's five defects took a few hours to fix and the
paragraph explaining why a versioned accessor's shape defeats a validator is
what stops the sixth. Attaching that to the code commit would misrepresent
both -- the diff reads as though it came with an essay, and the essay reads as
a footnote to a diff.

Two practical consequences, and they are the reason the split earns its keep:

- **A fold is written after the work is green**, because half of what it says
  is what the tests then found. A combined commit would either be made before
  the fold could be written or held open until it was.
- **`git log --oneline` reads as a list of findings.** Alternating work and
  `fold:` lines is a table of contents for section 26, which is what somebody
  looking for "when did we learn that" actually searches.

What this is *not* a licence for: an ordinary comment fix, a typo, or a
paragraph that merely restates what the diff already says. Those ride along
with the code, as the standing rule requires. The exception is for a fold --
a numbered section 26 entry with its invariants -- and for nothing else.

- **ASCII only** in all source, comments, and docstrings. Non-ASCII belongs
  only in intentional runtime data values, and there are none in this project.
- **Tabs carry structural indent level; spaces carry alignment within a level.**
  Continuation lines use one tab for indent, then spaces to the alignment
  column. If lines are short enough to merge, merge rather than align.
- No prescriptive tab width anywhere in the codebase or in generated output.
  Elastic tabstops are the model: the viewer decides width.
- Generated C follows the same tab/space rule, and so does the Python -- and
  that is checked rather than assumed. `make lint` cannot see emitted code: it
  lands in `build/`, which is skipped, and before that in string literals,
  which are excluded so section 17's golden texts keep their gutter. So
  `style_gate.check_text` takes text rather than a path, and
  `test/unit/test_generated_sources_follow_the_conventions.py` runs it over
  what every schema generates in all four languages plus the checks, the fuzz
  harness and the dissector (26.58).
- **No autoformatter.** `black` and `ruff format` rewrite tabs to spaces
  unconditionally and cannot be configured out of it, so `tool/style_gate.py`
  under `make style` is the enforcement instead. See
  `doc/decision/0003-source-formatting.md`.
- Lowercase filenames unless there is a reason otherwise, and `snake_case` over
  `camelCase` in every language.
- Every module has a docstring stating its single responsibility. If a module
  needs two sentences joined by "and", split the module.
- **Identifier casing in a schema is the author's.** snake_case and PascalCase
  are both first-class and may be mixed; nothing in the compiler reads casing.
  What the compiler does check is that two constructs never generate the same C
  identifier, which is a property of flattening a path rather than of how
  either name is spelled (`doc/decision/0013-identifier-conventions.md`).
  `example/telemetry/` is snake_case throughout, as the working proof. C++
  adds one rule of its own -- a member may not be called what its class is
  called, which `struct option { u8 option; }` reaches without trying -- and
  that backend renames the class and aliases the schema's name to it rather
  than refusing the schema (`doc/decision/0025-cpp-class-and-member-names.md`).
- **A member named for a target language's keyword keeps its name; the
  emitter moves.** `int`, `class`, `type` and `lambda` are all words some
  backend cannot spell, and all four are what specifications actually call
  their fields -- DNS has a CLASS. Most generated identifiers carry the whole
  path in front of them and are safe; what needs mangling is the few emitted
  *bare*, which is the owned struct's field and every C++ accessor. One
  trailing underscore in C, C++ and Python, `r#` in Rust, and decision 0013's
  gate already refuses the collision the underscore could create, because
  `int` and `int_` reach one C identifier (26.90).
- Single source of truth: the AST is built once from the source text and all
  passes read it. Never re-parse generated output. Never mutate a file
  in a second pass without full knowledge of the first pass's state.

### 25.1 The subject names a subsystem, from a settled list

A subject is `subsystem: summary`, imperative, no trailing period, under 75
columns. The body is plain prose wrapped at 75, and only prose: an aligned
two-column table or a C declaration keeps the shape somebody gave it. That
much is the standing rule and is not this project's to change.

What *is* this project's is which names go before the colon. They are settled
because the whole history now uses them, and inventing a synonym for one is
the drift the rule exists to prevent:

| prefix | what it covers |
|---|---|
| `situc:` | the compiler and its four backends -- the bulk of the log |
| `fold:` | a section 26 entry and the invariants it produced (25.0) |
| `tests:` | the suite, the oracles, the differential probes |
| `tools:` | the style gate, the sweep, the benchmark, the hooks |
| `std:` | the standard codec and kernel schemas |
| `build:` | the Makefile and the CMake entry point |
| `packaging:` | the Debian packaging |
| `example/<name>:` | one worked protocol, named: `example/mqtt:` |
| `examples:` | more than one of them in the same change |
| `runtime:` | a runtime, where it is the point rather than a backend |
| `README:` | the front page |
| `doc:` | this document, where the change is not a fold |
| `docs:` | the decision records |
| `suggestions:` | the evaluations, one file per evaluating project |

**A change that genuinely spans the tree takes no prefix.** That is the
standing rule rather than an oversight, and two commits in the history
qualify: phase 0, and the adoption of the shared style gate.

Where a verb from the standing set -- feature, fix, rework, remove, build,
test -- fits without displacing the finding the subject carries, it goes in.
Where the finding is the whole subject, the finding wins. These subjects are
the table of contents for section 26, and a uniform register would cost more
than the filterability it bought.

The history was reformatted to this on 2026-08-06: 313 commits to 311, the
two squashes being a README that landed beside the CMake entry point and a
pair of corrections to the same evaluation file. No content changed -- every
commit reused its original tree object. What the reformat measured on the way
is 26.78.

### 25.2 A rung is numbered; a layer is named

The ladder of decision 0032 has two words for its parts and they are not
interchangeable. **`layer` is the axis and its named values** -- the flag is
`--layer`, and it takes `view`, `edit`, `relate`, `frame`, `converse`,
`drive`. **`rung` is a position on that axis, and takes a number.** So "rung
3" and "`--layer relate`" name the same thing from the two directions, and
neither "layer 3" nor "rung relate" is written.

**The reason is that `layer` is already taken.** This document has to say
"upper-layer protocol", "link-layer CRC", "stuffing at the outermost layer"
and "the segment length is the IP layer's", because that is the word the
subject uses. A tool for describing protocol layers cannot number its own
layers 1 to 6 without colliding with the reader's other meaning on every
page. Numbering the rungs is what keeps the two apart, and the mixed
metaphor is the mitigation rather than the problem.

Measured before it was written down, because it was already being followed:
61 uses of `rung <n>` against 8 of `layer <n>`, and all 8 of those are inside
`doc/decision/0031` and `0032`, which are append-only and stay as written.
`rung <name>` appears nowhere.
`test_a_rung_is_numbered_and_a_layer_is_named` refuses `layer <n>` in this
document and in the README now, so the convention is checked rather than
merely observed.

It is not in `style_gate.py`, and the reason is worth stating because the
gate is the obvious home: that file is a verbatim copy of the shared source,
so a rule added here would be drift by construction, and a rule about *this
project's* ladder has no business in a gate three other trees run. A
project-specific convention gets a project-specific check.

### 25.3 A bill carries the date it was verified

**Set by the copyright holder 2026-10-22.** A *bill* is a comment in a
schema claiming the language cannot express something. It carries the date
somebody last checked it, on its own line at the end of the paragraph
making the claim:

    // operator whose operands are a field and a literal of a different kind.
    // (verified 2026-10-22)

The date means **verified on**, so it is not written without re-deriving
the claim. `verified 20` is the lookup path, and is distinguishable from a
decision citation or a source line:

    grep -rn 'verified 20' --include='*.situ' example/ std/

**Anchor where you can, because an anchor outlives a date.** A bill that
names a decision record, a refusal the compiler emits by name, or a line
in the source it was measured from says where to re-derive rather than
only when somebody last did. Six of the nine do.

**Date a claim that the language cannot do something. Do not date a claim
about what a construct does.** A bill is falsified silently by a language
addition -- the schema goes on compiling and nothing brings a reader back
to the sentence -- while a claim about a construct's behaviour is
falsified loudly, because every schema using it stops building. So
`example/ipv6ext`'s "what `while` asks and what `until` cannot" is not a
bill and is not dated, and a format fact never is.

**And when the language gains a construct, re-read the bills that asked
for it.** Not the corpus and not a sample: a bill that asks for something
names what it wants, so the files to check are findable the moment the
thing they asked for lands. 26.672 has the pass that set this, and the
stale bill that was sitting next to its own refutation while an audit
verified the refutation.

There is no gate. A stale bill reads exactly like a sound one, so the only
detector is re-derivation, and an age nag over nine lines would saturate.

---

## 26. Implementation plan

Phases carry a **Status** line until they are reached; keeping those current is
how this document doubles as the record of where the work is. A phase is
complete when its acceptance criteria pass, not when its code looks finished.

**Phases 0 through 14 are complete.** They are the plan as first written, plus
the three things that landed after it ran out: front end, layout solver,
capability lattice, requirements and blame chains, the C backend, expressions
and dynamic layout, variants, opaque regions, TLV, indexed tables, varints,
both codec tiers, the cryptographic model, the advisor, the MMIO target, the
`.proto` importer, documentation generation, the Wireshark dissector, and fixed
point and BCD. Every command section 21 names has landed, and
`FUTURE_COMMANDS` in `situc/cli.py` is empty.

Phases 0 through 8 are ordered by dependency; everything after is largely
independent of the rest.

**26.15 through 26.23 are complete too**: the built-in codec set, the three
non-C backends, the language server, cross-field invariants, text protocols,
schema evolution, and the constructs the worked examples asked for.
**Everything describing a single message is done.** What situ deliberately
does not cover *within* one is named where the construct that would cover it
would go -- 8.6.6 for a grammar -- rather than in a list of absences, which
goes stale the moment one of them lands. Signed text was on that list and is
not any more (26.297); so is the fractional text format that stood beside
8.6.6 in this sentence until 0056 built it (26.332). Twice now, which is the
habit working.

**The layer ladder is built, in all four backends and both walkers.**
Decision 0032 puts six rungs on one axis chosen at `situc build --layer`;
`view` is the default. 26.95 to 26.99 built rungs 2 to 6 in the four
backends and the Python walk, and 26.755 gave the C walker rung 3: it
refused `arg_field` until it could hold the two messages of a relation.

**For where the work stands now, see 0a at the top.** **What was open as of 2026-10-29**, with the record that carries each
reproduction. **None is now the copyright holder's.** Three were: whether
`required` should read every readable length (26.693), settled yes on
2026-11-09 and built for the plain sized member (26.946); which walker is
right about a nested struct's value (26.721), settled the same day
(26.944); and the walker guard-width reconciliation (26.689), whose four
divergences 2441fe89 closed without anybody noticing (26.945).

**What a session picking this up should take first**: the open items
below. The ladder this sentence named as first until 2026-10-30 was
finished by 26.95 to 26.99 and 26.755; it went on being named because
nothing re-read the sentence when the records closed.

- **`required` has seven records in four days and what is left of it is
  one design question.** The seventh arrived from bbq-predictor after the
  sixth was pushed: a counted run of FIXED-SIZE records was framed as a
  single record, so a 104-byte message of two entries was reported
  COMPLETE at 62 and held it to the last byte (26.734). `is_counted_run`
  excludes a fixed-size element on purpose -- such a run has a stride to
  multiply -- so the shape fell past all four guards in all four
  emitters, and `traverse.nests_one_struct` is the one predicate they
  ask now. bbq-predictor confirmed the fix against `bbq.situ` at
  714ac3c (inbox 20261029T1030Z): its reproduction traps at 601fa96 and
  passes at 714ac3c, and a 301-second framing fuzz ran 3,679,437 cases
  clean. Their re-vendor (their d0f551c) runs the framing case by
  default, and they report nothing further open. The function frames a
  message from bytes a caller has and nothing has validated, and every
  fault in the run was one shape: **two quantities computed in different
  places from different things, where neither bounds the other.**
  - 26.693, the first and the one that named the rule: a floor derived
    from `[min]` constraints against a total computed from unvalidated
    bytes, so bbq-predictor's `head_body` answered truncated-need-11 at
    ten bytes and **complete-need-10 at eleven**. The floor came out of
    `required` in all four backends on the holder's instruction. A bound
    derived from constraints is not a better bound, it is a different
    claim -- about valid messages, asked of a function handed invalid
    ones.
  - 26.723, the half of that floor nobody had written down: it was also
    a **bounds guard**. Reported by bbq-predictor as a regression, an
    ASan heap-buffer-overflow reading a counted run's count out of a
    buffer too short to hold it. C emitted the guard before the run
    branch all along; the other three emitted it after a branch that
    `continue`s, and only C++ is unsafe because only its accessors are
    not lax.
  - 26.724, the same rule in the run walk: each unreached element was
    credited `SIZE_MIN`, which is constraint-derived, and re-counted at
    its own honest bound when reached, so `need` FELL. `framing_floor`
    in `situc/traverse.py` is the structural figure, and the inequality
    it rests on is asserted over the corpus rather than argued.
  - 26.726, the same rule a third time: the varint and delimiter
    branches answered `have + 1`, a bound on one member, discarding the
    total the walk already held. `max(have + 1, at)` now.
  - **The standing advice of 26.693 has been acted on and is spent.** It
    said to find the clamped terms in the offset chain and ask whether a
    larger `have` can make the total smaller. The answer was that the
    clamp was never the mechanism: all three later faults are a figure
    quoted from the wrong authority, and none involves a clamp.
  - **Settled by the copyright holder 2026-11-09: `required` reads every
    length that is readable** (26.946). Built for the plain sized member
    in all four backends: the guard before a length is where the fields
    it names end, not where the member begins, so `udp_header` is told 10
    at six bytes where it was told 8 and then 10.
    `test_required_reads_a_length_once_it_arrives` holds it over the
    corpus, and `READS_LATE` names the seven structs framed by branches it
    has not reached yet -- a terminated run of records, two variants,
    a varint-placed length and three nested structs taking arguments.
    `[since]` members left it when the version came to be read at its own
    end (26.950), and a field after a varint when every early answer came
    to owe what follows it (26.952). A
    single nested member is credited its own floor before its bytes
    arrive, a counted run reads its count early and credits each element
    owed, and a variant is chosen once the fields measuring it arrive,
    which took seven off the list. Each entry must still read late, so the list
    shrinks as they are taken.
  - **A consumer asked whether the floor's removal was safe** (raidcfgd,
    inbox 20261110T1100Z). Regenerating from `5b925c0d`, it found the
    `have < <NAME>_SIZE_MIN` pre-check gone from thirteen `_required`
    functions, generated into a root daemon's untrusted-input path. It
    would not regenerate until it knew whether a truncated buffer was
    now read further. Answered in its inbox (20261110T1133Z): no.
    The floor was an answer, not a guard; 2025f692 removed it because it
    could exceed the truth for a frame breaking a `[min]`. Every read in
    `required` has its own `have <` guard, held by the exact-size ASan
    sweeps in `test_required_over_the_corpus.py`. The view still refuses
    `length < SIZE_MIN` with BOUNDS before anything decodes. Nothing in
    the generated code says that the floor's absence is deliberate; a
    regenerating consumer can only learn it from the log.
  - **raidcfgd's cppcheck run found a signed right shift in the runtime**
    (inbox 20261111T0055Z): `situ_zigzag_encode` took the sign as
    `value >> 63`, implementation-defined in C. Fixed with two more the
    same tool found in the C walker, and a live C/Python disagreement over
    a `when` rule's `/` that the same family led to (26.956). Answered in
    its inbox (20261111T0354Z).
- **The population story was wrong for one of them, and the correction
  is worth more than the fault** (26.725). 26.693 closed with "the
  property was right and the population was not", and 26.723's record
  borrowed that. It is false: `example/ble`'s own
  `le_advertising_report` reproduces 26.723, and has since `ble` was
  added for exactly that construct. **What was missing was ever handing
  `required` a buffer whose end was real.** The one sweep there was
  walks `example/http` out of a `const char req[]` on the stack, where
  an over-read lands inside another object and answers from whatever is
  in it. The general form: **a bound is only tested by an input whose
  edge exists**, and a test that supplies a length from a buffer with
  slack behind it has checked the arithmetic and not the bound.
- **The framing layer had no corpus-wide execution in any backend**
  until 26.725, and `situc/codegen/differ.py` -- the differential over
  all five spellings, and the source the C++ fuzz harness is built from
  -- did not mention `required` until 26.743. Its drivers now print a
  `required()` line per framed struct, an answer per prefix of the
  input, so every corpus message, random draw and C++ fuzz input
  reaches it. Two files ask what that cannot, which is why they stay:
  - `test/unit/test_required_over_the_corpus.py` owns the PROPERTIES,
    in C and C++: every `required` taking only bytes, every prefix to
    48, four fills, each prefix in a `malloc` of exactly its own length,
    under ASan and UBSan. This is where a missing bound is caught.
  - `test/unit/test_four_backends_frame_alike.py` owns AGREEMENT, in all
    four: the same sweep to 32, with each backend's answer sequence read
    back and compared token for token. 221 structs and 884
    (struct, fill) sequences. **It found Rust saturating at `usize::MAX`
    where the other three saturate at `u32::MAX` deliberately** -- five
    structs, and the divergence depended on the target's pointer width
    (26.732).
  - **Two backends agreeing wrongly is what the second cannot see**, and
    the properties are what see it. Neither is folded into the
    differential: both sweep uniform FILLS, which make every length zero
    or as large as its type allows, and a message or a random draw is
    neither -- 26.732 was found by the 0xFF fill.
- **A population is not only which schemas are swept but which bytes
  they are swept with** (26.727). The construct 26.724 needed -- a
  counted run whose element length carries a `[min]` -- was in no schema
  in the tree, and is in `test/schema/edges.situ` now. It took the
  construct AND a fourth fill chosen for it: a uniform fill makes a
  `u16` count either zero or enormous, so the step the fault lives in
  was unreachable under the first three. The same question is worth
  asking of every corpus-driven check here, and the schemas are counted
  where the inputs are not.
- **Rung 4 is emitted four ways and all four are compiled now**
  (26.692, 26.728, 26.729). C's gate has existed since 26.260 and C++'s
  and Python's since 2026-10-26; **Rust's landed 2026-10-29** and is in
  `test_codegen_rust.py` beside its three siblings. The entry here said
  Rust's was unbuilt and was right; a record that said only C's had ever
  been compiled was not, and 26.728 carries that correction.
  - **CLOSED 2026-10-29** (26.731). The last of it was `pickle_string`
    and `byte_run` in `test/schema/padded.situ`, and the three backends
    have C's `pad_to` branch now -- on the UNCLAMPED form 26.730 left
    rather than the clamped one that stood there, which had reported a
    message with a trailing pad COMPLETE three bytes short. Every
    backend's frame holdout set is empty; they are kept rather than
    deleted because the mechanism is live, and the next construct one
    backend gains before the others puts a schema back in them.
  - **The parking was wrong, which is the part worth keeping.** The run
    before deferred this as depending on whether `required` should read
    every readable length, because C's pad term was loose. Section 26's
    own sentence settles it -- four backends that disagreed would mean a
    schema means four things -- and the looseness turned out to be the
    safety fault 26.730 fixed. So the deferral held up a port AND left
    the fault that made the port look unattractive.
  - **Three of the five that gap used to hold were a different fault**
    (26.729), and the worst thing found this week. `coap`,
    `proto_message` and `tagged_options` each hold a `tlv` region, whose
    reach is schema-free, and C's length expression for one is the
    literal zero -- so C framed each at the length of its FIXED members.
    For `proto_message` that is zero: `situ_proto_message_required`
    answered `SITU_OK` with `*need = 0` for every input, and a caller
    doing what the header says -- *"call `next` until it answers
    SITU_ERR_TRUNCATED"* -- **looped for ever handing back zero-length
    views**. `frameable` refuses a `tlv` region now, beside the
    `indexed` branch it parallels, and C's `_required` asks `frameable`
    rather than judging again. C loses exactly three `_required`
    functions and gains none.
  - **A property sweep would have passed that one.** `need` never fell
    and was never below `have`, because it was never anything. What
    caught it is the per-schema non-vacuity floor in 26.725's C arm:
    *this schema answered 196 calls and not one truncated*. Fourth time
    this run that a count of what a check asked found what the check
    could not.
- ~~**Seven files in the main checkout were not group-readable**~~ (inbox
  20261112T0046Z): six decision records 26.846-26.853 and
  `situc/codegen/c/fuzz.py`, owned by the other account at mode 600, so the
  style gate, mypy and tests reading them failed with PermissionError for
  funk. **Closed 2026-11-12**: the holder ran the chmod; every file outside
  `.git` is group-readable and `tool/style_gate.py check` passes as funk
  (1592 files), checked here. Gates still run in a worktree, which is
  cheaper than trusting a shared checkout's modes.
- ~~**A scalar placed by `at` has no value getter in any backend**~~
  (found 2026-11-11). **Built 2026-11-12** (26.959): `<name>_value` beside
  the bytes in all four backends -- C `situ_s_c_value(msg, view, &v)`,
  C++ `c_value(msg, out)`, Rust `c_value(&self, msg) -> Result<T>`,
  Python property `c_value` -- reading through the byte accessor, for a
  plain 8/16/32/64-bit integer, big or little. An enum-typed, native-order,
  text, float or bit-field placed member keeps its bytes alone. The
  differential asks the value now and no longer asks a setter nobody
  emits.
- **No axis says "unreachable"** (26.689). `offset`, `stage`, `mutate` and
  `access` each carry part of it for a member no backend can place, and
  nothing says the whole.
- ~~**Does a variant arm a message's version predates occupy bytes?**~~
  **Settled by the copyright holder 2026-11-09: it frames as absent**
  (26.947). `edges.versioned_arm` with `rev = 1` and `pick = 2` was told
  3 by `required` and measured 3 by both walkers, while `view` and
  `validate` accepted the two bytes and the accessor refused the arm with
  VERSION. All four backends' `required` and both walkers now end that
  message at 2, and the walker's listing reads the arm as absent, as the
  accessors do.
- ~~**A ustar header's numbers end inside their width**~~ (`suggestion/hull.md`
  section 19). **Settled by the copyright holder 2026-11-10: the digits end
  at a NUL or a space** (26.948). Built as `[padded]`, opt-in, because
  cpio's `newc` fields and SMTP's reply code write every digit and a global
  rule would have accepted `25 ` as a reply code. `octal u32 mode[8]
  [padded]` reads `0000644` and a NUL, `0000644` and a space, `644` and
  five NULs and `00000644` as 420, and eight NULs as 0, which is how GNU
  tar writes an unused `devmajor`. `example/ustar` is the header and an
  entry with vectors GNU tar wrote, its checksum a `when` since 26.949.
  GNU's base-256 numbers stay open, in 26.948.
- ~~**Four walker identity divergences** of one shape (26.689)~~, a run
  whose declared length overflows the C walk's `size_bits`, where C
  refused naming no check and the Python walk named `fits_frame`.
  **Closed by 2441fe89, which nobody connected to this entry** (26.945):
  it made C name `fits_frame` there, for riff, and the four agree from
  that commit -- 99 of 149 refusals named differently at its parent, none
  at it. `IDENTITY_APART` is empty and held empty. The internal
  difference stays as C's own comment in `size_bits` records it -- C
  refuses an overflowing count where the backends clamp -- and is now
  invisible to every caller, which names the same check from both.
- ~~**Which walker is right about a nested struct's value, and should
  either answer at all?** (26.721).~~ **Settled by the copyright holder
  2026-11-09: the C walker is right** (26.944). C's answer had already
  changed by then: a6313f02 (26.837) moved it from the row's `size_bits`
  to the extent measured, for a read past the member, and the two walkers
  agreed from that day while this entry and `VALUES_APART` went on saying
  they did not. So the settled value is the measured extent, read as an
  integer of at most 64 bits and refused past that, in both walkers; no
  reader changed. `VALUES_APART` is empty and held empty.

**Four backends over one layout**, and the claim that matters is that they
agree. Each is tested against the C output on the same buffer, field by field,
because four backends that disagreed would mean a schema means four things.
What differs between them is not the bytes but how much of the lattice each
language can enforce rather than document:

| | C | C++ | Python | Rust |
|---|---|---|---|---|
| bounds | run time | run time | run time | run time |
| invalidation (12.3) | generation, checked in `SITU_CHECKED` | as C | generation, always | **borrow checker** |
| a length that cannot be lost | `_COUNT` macro | `span` | `memoryview` | slice |
| an error that cannot be dropped | no | `[[nodiscard]]` | exception | `Result` |
| the stage gate (14.3) | a struct anyone can fill in | **no public constructor** | a run-time token | **private field** |
| `atomic`, `repr` | documented | documented | documented | documented |

The two in bold are the ones a compiler refuses rather than a runtime reports,
and they are the argument for having written those backends.

**The shape of the test suite**, because its size is the argument for trusting
any of the above:

| Layer | Count | What it holds |
|---|---|---|
| compiler tests | 2685 | pytest over `situc/`, one file per module |
| generated C checks | ~670 | `gen-checks` output for every schema, self-checking (26.977) |
| schemas exercised | 27 | 23 examples, `header.situ`, `edges.situ`, two std |
| targets built | 3 | host, aarch64 under emulation, aarch64 big endian |
| backends compiled | 3 | every schema, as C++, Python and Rust, in the suite |

Every one of those numbers is a floor rather than a target, and every one of
them was stale when somebody last looked: the first said 1280 and the third
said 20, which is what a hand-maintained count does between the day it is
written and the day it is read. `test/unit/every_schema.py` is where the third
one comes from, and running the suite is where the first one does. The generated
checks are derived from the schemas, so adding an example adds coverage without
anybody writing a test. Diagnostics are snapshot-tested in
`test/unit/test_diagnostics.py`, which compares `render()` against the exact
expected text, because section 17 makes message quality the product rather
than a finish: a regression in the wording of a blame chain fails the build.

This line said `test/golden/` for a long time and no such directory has ever
existed. The docs gate could not see it, and by its own rules should not:
`doc_paths` reads backticked paths **in table rows** -- 26.144's finding that
"paths in prose are examples; paths in a table are a declared inventory" --
and skips any token ending in `/`, so a directory named in a sentence is
outside its scope twice over. The scope is right; the sentence was wrong.

Phases 0 through 8 are ordered by dependency, and 9 onward are largely
independent of each other. Do not implement ahead of the plan.

### 26.0 Phase 0: scaffolding

Moved to `doc/decision/26.0-phase-0-scaffolding.md`.

### 26.1 Phase 1: front end, static subset

Moved to `doc/decision/26.1-phase-1-front-end-static-subset.md`.

### 26.2 Phase 2: layout solver, static subset

Moved to `doc/decision/26.2-phase-2-layout-solver-static-subset.md`.

### 26.3 Phase 3: capability lattice

Moved to `doc/decision/26.3-phase-3-capability-lattice.md`.

### 26.4 Phase 4: C backend, static subset

Moved to `doc/decision/26.4-phase-4-c-backend-static-subset.md`.

### 26.5 Phase 5: expressions and dynamic layout

Moved to `doc/decision/26.5-phase-5-expressions-and-dynamic-layout.md`.

### 26.6 Phase 6: variants, opaque, TLV, indexed, varints

Moved to `doc/decision/26.6-phase-6-variants-opaque-tlv-indexed-varints.md`.

### 26.7 Phase 7: transforms, tier 1 (extern codecs)

Moved to `doc/decision/26.7-phase-7-transforms-tier-1-extern-codecs.md`.

### 26.8 Phase 8: cryptographic model

Moved to `doc/decision/26.8-phase-8-cryptographic-model.md`.

### 26.9 Phase 9: advisor

Moved to `doc/decision/26.9-phase-9-advisor.md`.

### 26.10 Phase 10: MMIO target

Moved to `doc/decision/26.10-phase-10-mmio-target.md`.

### 26.11 Phase 11: Rust backend

Moved to `doc/decision/26.11-phase-11-rust-backend.md`.

### 26.12 Phase 12: transforms, tier 2 (derived codecs)

Moved to `doc/decision/26.12-phase-12-transforms-tier-2-derived-codecs.md`.

### 26.13 Phase 13: `.proto` importer

Moved to `doc/decision/26.13-phase-13-proto-importer.md`.

### 26.14 Delivered after the plan ran out

Moved to `doc/decision/26.14-delivered-after-the-plan-ran-out.md`.

### 26.15 The built-in codec set

Moved to `doc/decision/26.15-the-built-in-codec-set.md`.

### 26.16 C++ backend

Moved to `doc/decision/26.16-c-backend.md`.

### 26.17 Python backend

Moved to `doc/decision/26.17-python-backend.md`.

### 26.18 Rust backend

Moved to `doc/decision/26.18-rust-backend.md`.

### 26.19 Language server

Moved to `doc/decision/26.19-language-server.md`.

### 26.20 Cross-field invariants

Moved to `doc/decision/26.20-cross-field-invariants.md`.

### 26.21 Text protocols

Moved to `doc/decision/26.21-text-protocols.md`.

### 26.22 Schema evolution

Moved to `doc/decision/26.22-schema-evolution.md`.

### 26.23 What the worked examples asked for

Moved to `doc/decision/26.23-what-the-worked-examples-asked-for.md`.

### 26.24 DNS name compression, and what it cost

Moved to `doc/decision/26.24-dns-name-compression-and-what-it-cost.md`.

### 26.25 The dissector reads the same layout

Moved to `doc/decision/26.25-the-dissector-reads-the-same-layout.md`.

### 26.26 What the folds keep finding

Moved to `doc/decision/26.26-what-the-folds-keep-finding.md`.

### 26.27 What fuzzing every schema found

Moved to `doc/decision/26.27-what-fuzzing-every-schema-found.md`.

### 26.28 Where a generated artifact cannot be purged

Moved to `doc/decision/26.28-where-a-generated-artifact-cannot-be-purged.md`.

### 26.29 One list, four runtimes

Moved to `doc/decision/26.29-one-list-four-runtimes.md`.

### 26.30 The second accessor family, and what it materializes

Moved to `doc/decision/26.30-the-second-accessor-family-and-what-it-materializes.md`.

### 26.31 Where the frontier is

Moved to `doc/decision/26.31-where-the-frontier-is.md`.

### 26.32 One question, four answers, and the shape of being wrong

Moved to `doc/decision/26.32-one-question-four-answers-and-the-shape-of-being-wrong.md`.

### 26.33 The runtime image, and why it is late

Moved to `doc/decision/26.33-the-runtime-image-and-why-it-is-late.md`.

### 26.34 Running it, and asking four at once

Moved to `doc/decision/26.34-running-it-and-asking-four-at-once.md`.

### 26.35 The sample nobody chose

Moved to `doc/decision/26.35-the-sample-nobody-chose.md`.

### 26.36 The example that needed a construct

Moved to `doc/decision/26.36-the-example-that-needed-a-construct.md`.

### 26.37 The expression language, and the host's own byte order

Moved to `doc/decision/26.37-the-expression-language-and-the-host-s-own-byte-order.md`.

### 26.38 The notes that outlived their phases

Moved to `doc/decision/26.38-the-notes-that-outlived-their-phases.md`.

### 26.39 The checksum that covers itself

Moved to `doc/decision/26.39-the-checksum-that-covers-itself.md`.

### 26.40 The radix nothing had used

Moved to `doc/decision/26.40-the-radix-nothing-had-used.md`.

### 26.41 The rest of the list

Moved to `doc/decision/26.41-the-rest-of-the-list.md`.

### 26.42 The search, and where the bracket was still a count

Moved to `doc/decision/26.42-the-search-and-where-the-bracket-was-still-a-count.md`.

### 26.43 Reading the artifact nothing compiles

Moved to `doc/decision/26.43-reading-the-artifact-nothing-compiles.md`.

### 26.44 Advice, taken rather than read

Moved to `doc/decision/26.44-advice-taken-rather-than-read.md`.

### 26.45 The number, and what the number counts

Moved to `doc/decision/26.45-the-number-and-what-the-number-counts.md`.

### 26.46 Writing the schemas nobody wrote

Moved to `doc/decision/26.46-writing-the-schemas-nobody-wrote.md`.

### 26.47 Putting the last fold's shapes in a schema

Moved to `doc/decision/26.47-putting-the-last-fold-s-shapes-in-a-schema.md`.

### 26.48 The constructs that had never met a run

Moved to `doc/decision/26.48-the-constructs-that-had-never-met-a-run.md`.

### 26.49 An offset the message decides, in the places that assumed otherwise

Moved to `doc/decision/26.49-an-offset-the-message-decides-in-the-places-that-assumed-otherwise.md`.

### 26.50 The sweep, as machinery rather than as an afternoon

Moved to `doc/decision/26.50-the-sweep-as-machinery-rather-than-as-an-afternoon.md`.

### 26.51 Emptying the list the sweep produced

Moved to `doc/decision/26.51-emptying-the-list-the-sweep-produced.md`.

### 26.52 The whole space, once

Moved to `doc/decision/26.52-the-whole-space-once.md`.

### 26.53 Widening the space, and what a region's extent means

Moved to `doc/decision/26.53-widening-the-space-and-what-a-region-s-extent-means.md`.

### 26.54 Nine hundred cells that were measuring the template

Moved to `doc/decision/26.54-nine-hundred-cells-that-were-measuring-the-template.md`.

### 26.55 MQTT, and what a real protocol found this time

Moved to `doc/decision/26.55-mqtt-and-what-a-real-protocol-found-this-time.md`.

### 26.56 The limitation that was not one

Moved to `doc/decision/26.56-the-limitation-that-was-not-one.md`.

### 26.57 Modbus, and the arm nobody selected

Moved to `doc/decision/26.57-modbus-and-the-arm-nobody-selected.md`.

### 26.58 The conventions reached the sources and stopped there

Moved to `doc/decision/26.58-the-conventions-reached-the-sources-and-stopped-there.md`.

### 26.59 A constraint behind a version

Moved to `doc/decision/26.59-a-constraint-behind-a-version.md`.

### 26.60 The advice that recommended an attribute nobody implemented

Moved to `doc/decision/26.60-the-advice-that-recommended-an-attribute-nobody-implemented.md`.

### 26.61 An oracle that is not us

Moved to `doc/decision/26.61-an-oracle-that-is-not-us.md`.

### 26.62 Seven oracles, and the one that was flaky before it was right

Moved to `doc/decision/26.62-seven-oracles-and-the-one-that-was-flaky-before-it-was-right.md`.

### 26.63 The rest of the stack, and a filter that had to be shared

Moved to `doc/decision/26.63-the-rest-of-the-stack-and-a-filter-that-had-to-be-shared.md`.

### 26.64 Modbus, whose oracle is a library and whose corpus is a stream

Moved to `doc/decision/26.64-modbus-whose-oracle-is-a-library-and-whose-corpus-is-a-stream.md`.

### 26.65 MQTT, and a reader that was regenerating its own input

Moved to `doc/decision/26.65-mqtt-and-a-reader-that-was-regenerating-its-own-input.md`.

### 26.66 The example three projects asked for

Moved to `doc/decision/26.66-the-example-three-projects-asked-for.md`.

### 26.67 The smaller bargain

Moved to `doc/decision/26.67-the-smaller-bargain.md`.

### 26.68 The gate that did not pass the gate

Moved to `doc/decision/26.68-the-gate-that-did-not-pass-the-gate.md`.

### 26.69 The other bargain

Moved to `doc/decision/26.69-the-other-bargain.md`.

### 26.70 One file, and only the part of it that is reached

Moved to `doc/decision/26.70-one-file-and-only-the-part-of-it-that-is-reached.md`.

### 26.71 What the sweep covers, stated once

Moved to `doc/decision/26.71-what-the-sweep-covers-stated-once.md`.

### 26.72 The axis, and the question it asked immediately

Moved to `doc/decision/26.72-the-axis-and-the-question-it-asked-immediately.md`.

### 26.73 What the sixth axis was worth

Moved to `doc/decision/26.73-what-the-sixth-axis-was-worth.md`.

### 26.74 The consolidation that was not one

Moved to `doc/decision/26.74-the-consolidation-that-was-not-one.md`.

### 26.75 Asking the emitter

Moved to `doc/decision/26.75-asking-the-emitter.md`.

### 26.76 The run that examined nothing, and read as clean

Moved to `doc/decision/26.76-the-run-that-examined-nothing-and-read-as-clean.md`.

### 26.77 The instrument builds somewhere it does not own

Moved to `doc/decision/26.77-the-instrument-builds-somewhere-it-does-not-own.md`.

### 26.78 The conventions the log did not follow, and the gate that agreed

Moved to `doc/decision/26.78-the-conventions-the-log-did-not-follow-and-the-gate-that-agreed.md`.

### 26.79 The image, and what packing a schema into one found

Moved to `doc/decision/26.79-the-image-and-what-packing-a-schema-into-one-found.md`.

### 26.80 The names the generated code needed and the schema could take

Moved to `doc/decision/26.80-the-names-the-generated-code-needed-and-the-schema-could-take.md`.

### 26.81 The walker, and the three things it disagreed about

Moved to `doc/decision/26.81-the-walker-and-the-three-things-it-disagreed-about.md`.

### 26.82 Growing the walk: runs, arms, gates

Moved to `doc/decision/26.82-growing-the-walk-runs-arms-gates.md`.

### 26.83 The delimited members, and where a truncated one ends

Moved to `doc/decision/26.83-the-delimited-members-and-where-a-truncated-one-ends.md`.

### 26.84 The last two decoded widths, and a variant's extent

Moved to `doc/decision/26.84-the-last-two-decoded-widths-and-a-variant-s-extent.md`.

### 26.85 What the first CI run found, including a buffer overrun

Moved to `doc/decision/26.85-what-the-first-ci-run-found-including-a-buffer-overrun.md`.

### 26.86 What the owned form can promise for a text number

Moved to `doc/decision/26.86-what-the-owned-form-can-promise-for-a-text-number.md`.

### 26.87 The archive nothing built, and the compiler nobody heard

Moved to `doc/decision/26.87-the-archive-nothing-built-and-the-compiler-nobody-heard.md`.

### 26.88 A nested sub-view, a tag, and the extent that was zero

Moved to `doc/decision/26.88-a-nested-sub-view-a-tag-and-the-extent-that-was-zero.md`.

### 26.89 `validate`, which cannot be rendered by halves

Moved to `doc/decision/26.89-validate-which-cannot-be-rendered-by-halves.md`.

### 26.90 A member named for a keyword, in four languages

Moved to `doc/decision/26.90-a-member-named-for-a-keyword-in-four-languages.md`.

### 26.91 The two things `validate` deferred, and the six bugs behind them

Moved to `doc/decision/26.91-the-two-things-validate-deferred-and-the-six-bugs-behind-them.md`.

### 26.92 The last twenty-one, and what they were really deferring over

Moved to `doc/decision/26.92-the-last-twenty-one-and-what-they-were-really-deferring-over.md`.

### 26.93 The file nothing referenced, except the tests

Moved to `doc/decision/26.93-the-file-nothing-referenced-except-the-tests.md`.

### 26.94 The attribute that was parsed, accepted and never checked

Moved to `doc/decision/26.94-the-attribute-that-was-parsed-accepted-and-never-checked.md`.

### 26.95 Rung 3: `relate`

Moved to `doc/decision/26.95-rung-3-relate.md`.

### 26.96 Rung 4: `frame`

Moved to `doc/decision/26.96-rung-4-frame.md`.

### 26.97 Rung 5: `converse`

Moved to `doc/decision/26.97-rung-5-converse.md`.

### 26.98 Rung 6: `drive`

Moved to `doc/decision/26.98-rung-6-drive.md`.

### 26.99 Rung 2: finishing `edit`

Moved to `doc/decision/26.99-rung-2-finishing-edit.md`.

### 26.100 The ladder, folded

Moved to `doc/decision/26.100-the-ladder-folded.md`.

### 26.101 The divergence that was recorded with the wrong side named

Moved to `doc/decision/26.101-the-divergence-that-was-recorded-with-the-wrong-side-named.md`.

### 26.102 The table nobody cleared, and the stack that was zero

Moved to `doc/decision/26.102-the-table-nobody-cleared-and-the-stack-that-was-zero.md`.

### 26.103 The delimiter scan, and the value a run does not have

Moved to `doc/decision/26.103-the-delimiter-scan-and-the-value-a-run-does-not-have.md`.

### 26.104 The constraint cpio's own comment defends, checked by nobody

Moved to `doc/decision/26.104-the-constraint-cpio-s-own-comment-defends-checked-by-nobody.md`.

### 26.105 The other form, and the schema that had to be written for it

Moved to `doc/decision/26.105-the-other-form-and-the-schema-that-had-to-be-written-for-it.md`.

### 26.106 The last construct, and the width its values could not show

Moved to `doc/decision/26.106-the-last-construct-and-the-width-its-values-could-not-show.md`.

### 26.107 The member that says where it is

Moved to `doc/decision/26.107-the-member-that-says-where-it-is.md`.

### 26.108 The run a device could measure and not read

Moved to `doc/decision/26.108-the-run-a-device-could-measure-and-not-read.md`.

### 26.109 The loop in the arena, and the bound that had a public entrance

Moved to `doc/decision/26.109-the-loop-in-the-arena-and-the-bound-that-had-a-public-entrance.md`.

### 26.110 The variant, and the fifth thing that is not a number

Moved to `doc/decision/26.110-the-variant-and-the-fifth-thing-that-is-not-a-number.md`.

### 26.111 `validate` in C, and the difference between two refusals

Moved to `doc/decision/26.111-validate-in-c-and-the-difference-between-two-refusals.md`.

### 26.112 The span checks, and `remaining` measured from the wrong end

Moved to `doc/decision/26.112-the-span-checks-and-remaining-measured-from-the-wrong-end.md`.

### 26.113 The walker, folded

Moved to `doc/decision/26.113-the-walker-folded.md`.

### 26.114 The ladder nobody had run

Moved to `doc/decision/26.114-the-ladder-nobody-had-run.md`.

### 26.115 One keyword doing two jobs, and the cast that lost a comparison

Moved to `doc/decision/26.115-one-keyword-doing-two-jobs-and-the-cast-that-lost-a-comparison.md`.

### 26.116 A struct named `protected`, and the keyword nobody checks

Moved to `doc/decision/26.116-a-struct-named-protected-and-the-keyword-nobody-checks.md`.

### 26.117 The attribute nobody declared, and the position nobody tried

Moved to `doc/decision/26.117-the-attribute-nobody-declared-and-the-position-nobody-tried.md`.

### 26.118 Three checks that could not have failed

Moved to `doc/decision/26.118-three-checks-that-could-not-have-failed.md`.

### 26.119 The floor check that skipped where the floor is broken

Moved to `doc/decision/26.119-the-floor-check-that-skipped-where-the-floor-is-broken.md`.

### 26.120 The standard that was requested and never enforced

Moved to `doc/decision/26.120-the-standard-that-was-requested-and-never-enforced.md`.

### 26.121 The floor the generated code was never held to

Moved to `doc/decision/26.121-the-floor-the-generated-code-was-never-held-to.md`.

### 26.122 The tag whose width meant nothing

Moved to `doc/decision/26.122-the-tag-whose-width-meant-nothing.md`.

### 26.123 The attribute that was parsed for eleven phases and read by none

Moved to `doc/decision/26.123-the-attribute-that-was-parsed-for-eleven-phases-and-read-by-none.md`.

### 26.124 An argument parser, as an evaluation of the text machinery

Moved to `doc/decision/26.124-an-argument-parser-as-an-evaluation-of-the-text-machinery.md`.

### 26.125 The bound that was stated once and readable nowhere

Moved to `doc/decision/26.125-the-bound-that-was-stated-once-and-readable-nowhere.md`.

### 26.126 The two defects the argv exercise left behind

Moved to `doc/decision/26.126-the-two-defects-the-argv-exercise-left-behind.md`.

### 26.127 The refusal the survey promised

Moved to `doc/decision/26.127-the-refusal-the-survey-promised.md`.

### 26.128 The field that says which key

Moved to `doc/decision/26.128-the-field-that-says-which-key.md`.

### 26.129 The signature keeps only kept promises

Moved to `doc/decision/26.129-the-signature-keeps-only-kept-promises.md`.

### 26.130 The key that was never allowed to be wrong, made wider

Moved to `doc/decision/26.130-the-key-that-was-never-allowed-to-be-wrong-made-wider.md`.

### 26.131 Three answers to the consumers

Moved to `doc/decision/26.131-three-answers-to-the-consumers.md`.

### 26.132 The floor stated, and the clamp that was checked by nothing

Moved to `doc/decision/26.132-the-floor-stated-and-the-clamp-that-was-checked-by-nothing.md`.

### 26.133 The session, folded

Moved to `doc/decision/26.133-the-session-folded.md`.

### 26.134 pad_to, built across the stack

Moved to `doc/decision/26.134-pad-to-built-across-the-stack.md`.

### 26.135 utf16, and the byte view a wide run never had

Moved to `doc/decision/26.135-utf16-and-the-byte-view-a-wide-run-never-had.md`.

### 26.136 Nine drivers, and the five bugs they found

Moved to `doc/decision/26.136-nine-drivers-and-the-five-bugs-they-found.md`.

### 26.137 Scope: what a protocol needs, situ implements

Moved to `doc/decision/26.137-scope-what-a-protocol-needs-situ-implements.md`.

### 26.138 A delimiter is a byte, and now it can be written

Moved to `doc/decision/26.138-a-delimiter-is-a-byte-and-now-it-can-be-written.md`.

### 26.139 8b10b is not a table code, and was listed as one in four places

Moved to `doc/decision/26.139-8b10b-is-not-a-table-code-and-was-listed-as-one-in-four-places.md`.

### 26.140 NRZI was in the same list, and the family that has it already did

Moved to `doc/decision/26.140-nrzi-was-in-the-same-list-and-the-family-that-has-it-already-did.md`.

### 26.141 `make fuzz` run, and what "no crash in 36 harnesses" is worth

Moved to `doc/decision/26.141-make-fuzz-run-and-what-no-crash-in-36-harnesses-is-worth.md`.

### 26.142 State between items, which three protocols have wanted this week

Moved to `doc/decision/26.142-state-between-items-which-three-protocols-have-wanted-this-week.md`.

### 26.143 What the CI history is evidence of, which is two things

Moved to `doc/decision/26.143-what-the-ci-history-is-evidence-of-which-is-two-things.md`.

### 26.144 What is open, and what was tried and did not work

Moved to `doc/decision/26.144-what-is-open-and-what-was-tried-and-did-not-work.md`.

### 26.145 What stands behind the last thirty commits

Moved to `doc/decision/26.145-what-stands-behind-the-last-thirty-commits.md`.

### 26.146 USB's NRZI, and a gap that was filed as a decision

Moved to `doc/decision/26.146-usb-s-nrzi-and-a-gap-that-was-filed-as-a-decision.md`.

### 26.147 A named code's overhead is the code's, and three declare it short

Moved to `doc/decision/26.147-a-named-code-s-overhead-is-the-code-s-and-three-declare-it-short.md`.

### 26.148 USB's bit stuffing, and the whole of its line coding

Moved to `doc/decision/26.148-usb-s-bit-stuffing-and-the-whole-of-its-line-coding.md`.

### 26.149 The partial symbol three table codes encoded half of

Moved to `doc/decision/26.149-the-partial-symbol-three-table-codes-encoded-half-of.md`.

### 26.150 The axis the scrambler pair was built to demonstrate, measured

Moved to `doc/decision/26.150-the-axis-the-scrambler-pair-was-built-to-demonstrate-measured.md`.

### 26.151 The README, and which direction a front page goes stale in

Moved to `doc/decision/26.151-the-readme-and-which-direction-a-front-page-goes-stale-in.md`.

### 26.152 CI, and the half of the floor gate nobody was holding

Moved to `doc/decision/26.152-ci-and-the-half-of-the-floor-gate-nobody-was-holding.md`.

### 26.153 The first CI run in forty commits, and what it caught

Moved to `doc/decision/26.153-the-first-ci-run-in-forty-commits-and-what-it-caught.md`.

### 26.154 The first green in three weeks, and what it is worth

Moved to `doc/decision/26.154-the-first-green-in-three-weeks-and-what-it-is-worth.md`.

### 26.155 The skip guard counted the wrong population

Moved to `doc/decision/26.155-the-skip-guard-counted-the-wrong-population.md`.

### 26.156 A kernel argument nothing reads, and the one that costs

Moved to `doc/decision/26.156-a-kernel-argument-nothing-reads-and-the-one-that-costs.md`.

### 26.157 Perl and PicoLisp, when there is nothing left to hold them up

Moved to `doc/decision/26.157-perl-and-picolisp-when-there-is-nothing-left-to-hold-them-up.md`.

### 26.158 The step that verifies the toolchains could not fail

Moved to `doc/decision/26.158-the-step-that-verifies-the-toolchains-could-not-fail.md`.

### 26.159 A form the vocabulary could not see, and a lesson that reached one family

Moved to `doc/decision/26.159-a-form-the-vocabulary-could-not-see-and-a-lesson-that-reached-one-family.md`.

### 26.160 One rule, four constructs, and it was written on one

Moved to `doc/decision/26.160-one-rule-four-constructs-and-it-was-written-on-one.md`.

### 26.161 The arguments only the emitter reads, and their defaults

Moved to `doc/decision/26.161-the-arguments-only-the-emitter-reads-and-their-defaults.md`.

### 26.162 A caveat in the position of a reason, and the cache that hid a sabotage

Moved to `doc/decision/26.162-a-caveat-in-the-position-of-a-reason-and-the-cache-that-hid-a-sabotage.md`.

### 26.163 A fix that stayed in the rule that produced it

Moved to `doc/decision/26.163-a-fix-that-stayed-in-the-rule-that-produced-it.md`.

### 26.164 A bound that parsed, changed nothing, and asked for itself again

Moved to `doc/decision/26.164-a-bound-that-parsed-changed-nothing-and-asked-for-itself-again.md`.

### 26.165 The cheapest number in the range, under the name of the dearest

Moved to `doc/decision/26.165-the-cheapest-number-in-the-range-under-the-name-of-the-dearest.md`.

### 26.166 A heading, a verb, and a sample nobody could have checked

Moved to `doc/decision/26.166-a-heading-a-verb-and-a-sample-nobody-could-have-checked.md`.

### 26.167 The annotation said the new check was dead code

Moved to `doc/decision/26.167-the-annotation-said-the-new-check-was-dead-code.md`.

### 26.168 An unmarked cut, and a gate that could not see an absence

Moved to `doc/decision/26.168-an-unmarked-cut-and-a-gate-that-could-not-see-an-absence.md`.

### 26.169 The document was right about a tree that no longer exists

Moved to `doc/decision/26.169-the-document-was-right-about-a-tree-that-no-longer-exists.md`.

### 26.170 The specification refuted itself, fourteen thousand lines apart

Moved to `doc/decision/26.170-the-specification-refuted-itself-fourteen-thousand-lines-apart.md`.

### 26.171 `make test` was credited with three things it has never run

Moved to `doc/decision/26.171-make-test-was-credited-with-three-things-it-has-never-run.md`.

### 26.172 A struct's size was printed as its minimum, with nothing to say so

Moved to `doc/decision/26.172-a-struct-s-size-was-printed-as-its-minimum-with-nothing-to-say-so.md`.

### 26.173 The fix left the same defect one `if` away from itself

Moved to `doc/decision/26.173-the-fix-left-the-same-defect-one-if-away-from-itself.md`.

### 26.174 What a `file` target would actually change, measured

Moved to `doc/decision/26.174-what-a-file-target-would-actually-change-measured.md`.

### 26.175 The `file` target, built

Moved to `doc/decision/26.175-the-file-target-built.md`.

### 26.176 The axis moved and the header said nothing

Moved to `doc/decision/26.176-the-axis-moved-and-the-header-said-nothing.md`.

### 26.177 Every parameterised value in the image said "could not tell"

Moved to `doc/decision/26.177-every-parameterised-value-in-the-image-said-could-not-tell.md`.

### 26.178 `readable` finally got its mirror

Moved to `doc/decision/26.178-readable-finally-got-its-mirror.md`.

### 26.179 The write path, and the row it arrived through

Moved to `doc/decision/26.179-the-write-path-and-the-row-it-arrived-through.md`.

### 26.180 A run written at its own length moves nothing

Moved to `doc/decision/26.180-a-run-written-at-its-own-length-moves-nothing.md`.

### 26.181 The contract that exists to prevent a second model had no test

Moved to `doc/decision/26.181-the-contract-that-exists-to-prevent-a-second-model-had-no-test.md`.

### 26.182 The diagram was drawn to the minimum, not to the struct

Moved to `doc/decision/26.182-the-diagram-was-drawn-to-the-minimum-not-to-the-struct.md`.

### 26.183 The dissector read the located member wherever the walk had reached

Moved to `doc/decision/26.183-the-dissector-read-the-located-member-wherever-the-walk-had-reached.md`.

### 26.184 A packed expression read a nested field at the wrong base

Moved to `doc/decision/26.184-a-packed-expression-read-a-nested-field-at-the-wrong-base.md`.

### 26.185 The differential compares the intersection, and the defects were outside it

Moved to `doc/decision/26.185-the-differential-compares-the-intersection-and-the-defects-were-outside-it.md`.

### 26.186 The fidelity report was the feature, and it under-reported

Moved to `doc/decision/26.186-the-fidelity-report-was-the-feature-and-it-under-reported.md`.

### 26.187 The diff called a regression neither direction, and a growth better

Moved to `doc/decision/26.187-the-diff-called-a-regression-neither-direction-and-a-growth-better.md`.

### 26.188 DTLS's whole payload came back as one byte, in three backends

Moved to `doc/decision/26.188-dtls-s-whole-payload-came-back-as-one-byte-in-three-backends.md`.

### 26.189 Two remedies that could not be taken

Moved to `doc/decision/26.189-two-remedies-that-could-not-be-taken.md`.

### 26.190 The gate that compared four empty sets

Moved to `doc/decision/26.190-the-gate-that-compared-four-empty-sets.md`.

### 26.191 The third construct of a class the signature knew about

Moved to `doc/decision/26.191-the-third-construct-of-a-class-the-signature-knew-about.md`.

### 26.192 Two sections under one tag, and the pool that shadowed the pool

Moved to `doc/decision/26.192-two-sections-under-one-tag-and-the-pool-that-shadowed-the-pool.md`.

### 26.193 The image's own schema said version 2, and nothing had ever asked

Moved to `doc/decision/26.193-the-image-s-own-schema-said-version-2-and-nothing-had-ever-asked.md`.

### 26.194 Half a gate nobody had watched fail

Moved to `doc/decision/26.194-half-a-gate-nobody-had-watched-fail.md`.

### 26.195 Two witnesses, one hand: the round trip that could not see ten fields

Moved to `doc/decision/26.195-two-witnesses-one-hand-the-round-trip-that-could-not-see-ten-fields.md`.

### 26.196 The one attribute whose whole purpose is to give up a guarantee

Moved to `doc/decision/26.196-the-one-attribute-whose-whole-purpose-is-to-give-up-a-guarantee.md`.

### 26.197 The piece 26.188 said was owed

Moved to `doc/decision/26.197-the-piece-26-188-said-was-owed.md`.

### 26.198 Five rows checked, one not, and the sixth is the one that drifted

Moved to `doc/decision/26.198-five-rows-checked-one-not-and-the-sixth-is-the-one-that-drifted.md`.

### 26.199 Two claims the falsifier never attacked, and never said so

Moved to `doc/decision/26.199-two-claims-the-falsifier-never-attacked-and-never-said-so.md`.

### 26.200 One source line, two answers, and the editor picked one

Moved to `doc/decision/26.200-one-source-line-two-answers-and-the-editor-picked-one.md`.

### 26.201 The dissector was the description nobody compared, and it was wrong twice

Moved to `doc/decision/26.201-the-dissector-was-the-description-nobody-compared-and-it-was-wrong-twice.md`.

### 26.202 `pad_to` aligns from a base 0043 does not name, and nothing has asked

Moved to `doc/decision/26.202-pad-to-aligns-from-a-base-0043-does-not-name-and-nothing-has-asked.md`.

### 26.203 Two grammars, one hand, and nine spellings neither knew

Moved to `doc/decision/26.203-two-grammars-one-hand-and-nine-spellings-neither-knew.md`.

### 26.204 The oracle that existed to avoid situ-against-situ, and one family it never reached

Moved to `doc/decision/26.204-the-oracle-that-existed-to-avoid-situ-against-situ-and-one-family-it-never-reached.md`.

### 26.205 The construct with one example and no outside witness

Moved to `doc/decision/26.205-the-construct-with-one-example-and-no-outside-witness.md`.

### 26.206 Counting the corpus, not just the codecs

Moved to `doc/decision/26.206-counting-the-corpus-not-just-the-codecs.md`.

### 26.207 One schema, two meanings: the host's precedence table decided

Moved to `doc/decision/26.207-one-schema-two-meanings-the-host-s-precedence-table-decided.md`.

### 26.208 `/` is C's, and two of the four backends are not C

Moved to `doc/decision/26.208-is-c-s-and-two-of-the-four-backends-are-not-c.md`.

### 26.209 The offset is not the extent, and the map had already said so

Moved to `doc/decision/26.209-the-offset-is-not-the-extent-and-the-map-had-already-said-so.md`.

### 26.210 The exclusion the stub could have earned its way out of

Moved to `doc/decision/26.210-the-exclusion-the-stub-could-have-earned-its-way-out-of.md`.

### 26.211 Coextensive, tested in one direction only

Moved to `doc/decision/26.211-coextensive-tested-in-one-direction-only.md`.

### 26.212 Four vacuous gates, and the sweep that found no fifth

Moved to `doc/decision/26.212-four-vacuous-gates-and-the-sweep-that-found-no-fifth.md`.

### 26.213 One invariant in the corpus, and three meanings for the rest

Moved to `doc/decision/26.213-one-invariant-in-the-corpus-and-three-meanings-for-the-rest.md`.

### 26.214 The closed set nobody opened

Moved to `doc/decision/26.214-the-closed-set-nobody-opened.md`.

### 26.215 A third of the diagnostics have never been read

Moved to `doc/decision/26.215-a-third-of-the-diagnostics-have-never-been-read.md`.

### 26.216 What this session did, and what it cost to find out

Moved to `doc/decision/26.216-what-this-session-did-and-what-it-cost-to-find-out.md`.

### 26.217 Two documents that said what the code does not, both settled

Moved to `doc/decision/26.217-two-documents-that-said-what-the-code-does-not-both-settled.md`.

### 26.218 The register, settled: five closed, and three that are not mine

Moved to `doc/decision/26.218-the-register-settled-five-closed-and-three-that-are-not-mine.md`.

### 26.219 The refusal was not strictness, it was the only rule five can hold

Moved to `doc/decision/26.219-the-refusal-was-not-strictness-it-was-the-only-rule-five-can-hold.md`.

### 26.220 The shift rule, built, and the width that is not the field's

Moved to `doc/decision/26.220-the-shift-rule-built-and-the-width-that-is-not-the-field-s.md`.

### 26.221 The ladder's one gate had never refused anything

Moved to `doc/decision/26.221-the-ladder-s-one-gate-had-never-refused-anything.md`.

### 26.222 Packed decimal read as bits, and a valid clock refused

Moved to `doc/decision/26.222-packed-decimal-read-as-bits-and-a-valid-clock-refused.md`.

### 26.223 The half-fix that broke a round trip nothing was running

Moved to `doc/decision/26.223-the-half-fix-that-broke-a-round-trip-nothing-was-running.md`.

### 26.224 The image said which end the bits start from

Moved to `doc/decision/26.224-the-image-said-which-end-the-bits-start-from.md`.

### 26.225 The write pass never wrote a negative number

Moved to `doc/decision/26.225-the-write-pass-never-wrote-a-negative-number.md`.

### 26.226 Two sweeps that found nothing, and the description that was right

Moved to `doc/decision/26.226-two-sweeps-that-found-nothing-and-the-description-that-was-right.md`.

### 26.227 A rule stated twice, tested once, and implemented nowhere

Moved to `doc/decision/26.227-a-rule-stated-twice-tested-once-and-implemented-nowhere.md`.

### 26.228 `at expr` measured from the wrong base

Moved to `doc/decision/26.228-at-expr-measured-from-the-wrong-base.md`.

### 26.229 The construct seam, followed to three clean answers

Moved to `doc/decision/26.229-the-construct-seam-followed-to-three-clean-answers.md`.

### 26.230 Two constructs accepted, and what each is waiting on

Moved to `doc/decision/26.230-two-constructs-accepted-and-what-each-is-waiting-on.md`.

### 26.231 The walker names the check that refused, and nothing else changed

Moved to `doc/decision/26.231-the-walker-names-the-check-that-refused-and-nothing-else-changed.md`.

### 26.232 C names the member that refused, and `validate` is a wrapper

Moved to `doc/decision/26.232-c-names-the-member-that-refused-and-validate-is-a-wrapper.md`.

### 26.233 Two bounds accepted where the answer was a refusal

Moved to `doc/decision/26.233-two-bounds-accepted-where-the-answer-was-a-refusal.md`.

### 26.234 The magic situ cannot write, found by three schemas independently

Moved to `doc/decision/26.234-the-magic-situ-cannot-write-found-by-three-schemas-independently.md`.

### 26.235 The generated comment that disagreed with the generated code

Moved to `doc/decision/26.235-the-generated-comment-that-disagreed-with-the-generated-code.md`.

### 26.236 A guard whose every clause was true, over the wrong set

Moved to `doc/decision/26.236-a-guard-whose-every-clause-was-true-over-the-wrong-set.md`.

### 26.237 Two attributes that parsed, and then were skipped

Moved to `doc/decision/26.237-two-attributes-that-parsed-and-then-were-skipped.md`.

### 26.238 One constraint, two spellings, two generated surfaces

Moved to `doc/decision/26.238-one-constraint-two-spellings-two-generated-surfaces.md`.

### 26.239 The construct that seals names its algorithm; the one that summarises cannot

Moved to `doc/decision/26.239-the-construct-that-seals-names-its-algorithm-the-one-that-summarises-cannot.md`.

### 26.240 A magic is one comparison now, in four backends and not the fifth

Moved to `doc/decision/26.240-a-magic-is-one-comparison-now-in-four-backends-and-not-the-fifth.md`.

### 26.241 The image carries the bytes, and a preamble states its content

Moved to `doc/decision/26.241-the-image-carries-the-bytes-and-a-preamble-states-its-content.md`.

### 26.242 A signature has no byte order, so the enum has no integer

Moved to `doc/decision/26.242-a-signature-has-no-byte-order-so-the-enum-has-no-integer.md`.

### 26.243 The checksum computes itself, in the two backends that can

Moved to `doc/decision/26.243-the-checksum-computes-itself-in-the-two-backends-that-can.md`.

### 26.244 Writing one real example found three bugs nothing else could

Moved to `doc/decision/26.244-writing-one-real-example-found-three-bugs-nothing-else-could.md`.

### 26.245 Every CRC anybody uses, and not the sum on almost every packet

Moved to `doc/decision/26.245-every-crc-anybody-uses-and-not-the-sum-on-almost-every-packet.md`.

### 26.246 Three languages, one polynomial

Moved to `doc/decision/26.246-three-languages-one-polynomial.md`.

### 26.247 The hole becomes a parameter, and IPv4 computes its own checksum

Moved to `doc/decision/26.247-the-hole-becomes-a-parameter-and-ipv4-computes-its-own-checksum.md`.

### 26.248 Two spans, and the last two IP checksums bind

Moved to `doc/decision/26.248-two-spans-and-the-last-two-ip-checksums-bind.md`.

### 26.249 The example was wrong, and only computing found it

Moved to `doc/decision/26.249-the-example-was-wrong-and-only-computing-found-it.md`.

### 26.250 An arm's magic, checked whatever arm arrived

Moved to `doc/decision/26.250-an-arm-s-magic-checked-whatever-arm-arrived.md`.

### 26.251 The sixteen-byte magic, and two databases rather than one

Moved to `doc/decision/26.251-the-sixteen-byte-magic-and-two-databases-rather-than-one.md`.

### 26.252 The entry a test cited and nobody wrote

Moved to `doc/decision/26.252-the-entry-a-test-cited-and-nobody-wrote.md`.

### 26.253 `remaining` reached the contract and not the code

Moved to `doc/decision/26.253-remaining-reached-the-contract-and-not-the-code.md`.

### 26.254 One construct, six descriptions, and five of them wrong

Moved to `doc/decision/26.254-one-construct-six-descriptions-and-five-of-them-wrong.md`.

### 26.255 A byte has no byte order

Moved to `doc/decision/26.255-a-byte-has-no-byte-order.md`.

### 26.256 A run that is not unrolled does not move the cursor

Moved to `doc/decision/26.256-a-run-that-is-not-unrolled-does-not-move-the-cursor.md`.

### 26.257 The traceback respec reported, still available under another name

Moved to `doc/decision/26.257-the-traceback-respec-reported-still-available-under-another-name.md`.

### 26.258 Refused, and nothing refused

Moved to `doc/decision/26.258-refused-and-nothing-refused.md`.

### 26.259 One schema, one language building it and three raising

Moved to `doc/decision/26.259-one-schema-one-language-building-it-and-three-raising.md`.

### 26.260 A reader calling the function its own header declined to write

Moved to `doc/decision/26.260-a-reader-calling-the-function-its-own-header-declined-to-write.md`.

### 26.261 The axis was enumerated and the member was always data-sized

Moved to `doc/decision/26.261-the-axis-was-enumerated-and-the-member-was-always-data-sized.md`.

### 26.262 An element the frame does not reach, and the instrument that cannot see it

Moved to `doc/decision/26.262-an-element-the-frame-does-not-reach-and-the-instrument-that-cannot-see-it.md`.

### 26.263 The C walker read a nested struct as its minimum

Moved to `doc/decision/26.263-the-c-walker-read-a-nested-struct-as-its-minimum.md`.

### 26.264 A guard that tested alignment under a comment about dynamism

Moved to `doc/decision/26.264-a-guard-that-tested-alignment-under-a-comment-about-dynamism.md`.

### 26.265 A pad counted as no bytes, and the total that is not an offset

Moved to `doc/decision/26.265-a-pad-counted-as-no-bytes-and-the-total-that-is-not-an-offset.md`.

### 26.266 The third branch of the same emitter

Moved to `doc/decision/26.266-the-third-branch-of-the-same-emitter.md`.

### 26.267 Two predicates, one spelling apart, six descriptions wrong

Moved to `doc/decision/26.267-two-predicates-one-spelling-apart-six-descriptions-wrong.md`.

### 26.268 The copy that knew less, and a message covering five causes

Moved to `doc/decision/26.268-the-copy-that-knew-less-and-a-message-covering-five-causes.md`.

### 26.269 A value in scope, and the sentence beside it not asking

Moved to `doc/decision/26.269-a-value-in-scope-and-the-sentence-beside-it-not-asking.md`.

### 26.270 A negative reads as zero, in five descriptions and not the sixth

Moved to `doc/decision/26.270-a-negative-reads-as-zero-in-five-descriptions-and-not-the-sixth.md`.

### 26.271 The strict reader where the lax one belongs, and two near-misses

Moved to `doc/decision/26.271-the-strict-reader-where-the-lax-one-belongs-and-two-near-misses.md`.

### 26.272 Generated code the size of hand-written, except where it was 3x

Moved to `doc/decision/26.272-generated-code-the-size-of-hand-written-except-where-it-was-3x.md`.

### 26.273 A bound the descriptions disagreed about, behind a subcommand split

Moved to `doc/decision/26.273-a-bound-the-descriptions-disagreed-about-behind-a-subcommand-split.md`.

### 26.274 The conversion the accessor applies and the checker beside it skips

Moved to `doc/decision/26.274-the-conversion-the-accessor-applies-and-the-checker-beside-it-skips.md`.

### 26.275 A round trip cannot see a conversion dropped from both sides

Moved to `doc/decision/26.275-a-round-trip-cannot-see-a-conversion-dropped-from-both-sides.md`.

### 26.276 A capability withheld for a reason that was false

Moved to `doc/decision/26.276-a-capability-withheld-for-a-reason-that-was-false.md`.

### 26.277 The library situ installed and gave nobody a way to name

Moved to `doc/decision/26.277-the-library-situ-installed-and-gave-nobody-a-way-to-name.md`.

### 26.278 The examples ship, and become a library by being importable

Moved to `doc/decision/26.278-the-examples-ship-and-become-a-library-by-being-importable.md`.

### 26.279 Three breakages in `make test-c`, stacked behind each other

Moved to `doc/decision/26.279-three-breakages-in-make-test-c-stacked-behind-each-other.md`.

### 26.280 A guard aimed wider than its subject, and two that hid each other

Moved to `doc/decision/26.280-a-guard-aimed-wider-than-its-subject-and-two-that-hid-each-other.md`.

### 26.281 Bounded recursion, and the one line that was doing the refusing

Moved to `doc/decision/26.281-bounded-recursion-and-the-one-line-that-was-doing-the-refusing.md`.

### 26.282 A proxy that agreed with the thing for every schema in the corpus

Moved to `doc/decision/26.282-a-proxy-that-agreed-with-the-thing-for-every-schema-in-the-corpus.md`.

### 26.283 The same bound in four descriptions, and the directive behind it

Moved to `doc/decision/26.283-the-same-bound-in-four-descriptions-and-the-directive-behind-it.md`.

### 26.284 Where a depth refusal can live, and where it cannot

Moved to `doc/decision/26.284-where-a-depth-refusal-can-live-and-where-it-cannot.md`.

### 26.285 Two paths answering one question from two different facts

Moved to `doc/decision/26.285-two-paths-answering-one-question-from-two-different-facts.md`.

### 26.286 The walker's ceiling was a number nobody had compared

Moved to `doc/decision/26.286-the-walker-s-ceiling-was-a-number-nobody-had-compared.md`.

### 26.287 Two readers of one image, agreeing about different messages

Moved to `doc/decision/26.287-two-readers-of-one-image-agreeing-about-different-messages.md`.

### 26.288 The cycle is the unit, and six descriptions disagreed by one

Moved to `doc/decision/26.288-the-cycle-is-the-unit-and-six-descriptions-disagreed-by-one.md`.

### 26.289 What JSON asked for, and the eight things it found on the way

Moved to `doc/decision/26.289-what-json-asked-for-and-the-eight-things-it-found-on-the-way.md`.

### 26.290 A character is not a byte, and a terminator is not a separator

Moved to `doc/decision/26.290-a-character-is-not-a-byte-and-a-terminator-is-not-a-separator.md`.

### 26.291 A terminator is not a separator, and JSON is described

Moved to `doc/decision/26.291-a-terminator-is-not-a-separator-and-json-is-described.md`.

### 26.292 Whitespace is a member's, and the bill said it could not be

Moved to `doc/decision/26.292-whitespace-is-a-member-s-and-the-bill-said-it-could-not-be.md`.

### 26.293 Two reasons one gate was red, and the second hid the first

Moved to `doc/decision/26.293-two-reasons-one-gate-was-red-and-the-second-hid-the-first.md`.

### 26.294 A check that fits in one byte, and a corpus that does not

Moved to `doc/decision/26.294-a-check-that-fits-in-one-byte-and-a-corpus-that-does-not.md`.

### 26.295 A directive is a claim about the file it is written in

Moved to `doc/decision/26.295-a-directive-is-a-claim-about-the-file-it-is-written-in.md`.

### 26.296 The packer resolved a character against the wrong file

Moved to `doc/decision/26.296-the-packer-resolved-a-character-against-the-wrong-file.md`.

### 26.297 A text number the schema declared signed, and nothing read

Moved to `doc/decision/26.297-a-text-number-the-schema-declared-signed-and-nothing-read.md`.

### 26.298 The trim set was HTTP's, in a compiler that is not HTTP's

Moved to `doc/decision/26.298-the-trim-set-was-http-s-in-a-compiler-that-is-not-http-s.md`.

### 26.299 The gap named the construct that closed it

Moved to `doc/decision/26.299-the-gap-named-the-construct-that-closed-it.md`.

### 26.300 Two attributes in one file, one question, two answers

Moved to `doc/decision/26.300-two-attributes-in-one-file-one-question-two-answers.md`.

### 26.301 A generated comment that named the wrong one of a pair

Moved to `doc/decision/26.301-a-generated-comment-that-named-the-wrong-one-of-a-pair.md`.

### 26.302 The differential could not see a delimited member's length

Moved to `doc/decision/26.302-the-differential-could-not-see-a-delimited-member-s-length.md`.

### 26.303 A reason that was true when it was written

Moved to `doc/decision/26.303-a-reason-that-was-true-when-it-was-written.md`.

### 26.304 A private copy of a decision the layer owns

Moved to `doc/decision/26.304-a-private-copy-of-a-decision-the-layer-owns.md`.

### 26.305 The members nothing compared were the ones that underflow

Moved to `doc/decision/26.305-the-members-nothing-compared-were-the-ones-that-underflow.md`.

### 26.306 A check on every access that nothing can make fail

Moved to `doc/decision/26.306-a-check-on-every-access-that-nothing-can-make-fail.md`.

### 26.307 The check is real now, and one line is why it was not

Moved to `doc/decision/26.307-the-check-is-real-now-and-one-line-is-why-it-was-not.md`.

### 26.308 A sweep that was wrong five times out of six

Moved to `doc/decision/26.308-a-sweep-that-was-wrong-five-times-out-of-six.md`.

### 26.309 A differential that disagreed about a value nobody disputes

Moved to `doc/decision/26.309-a-differential-that-disagreed-about-a-value-nobody-disputes.md`.

### 26.310 Five more copies of one rule, and a suite I had not run

Moved to `doc/decision/26.310-five-more-copies-of-one-rule-and-a-suite-i-had-not-run.md`.

### 26.311 Two gates in `make check` that nobody had run

Moved to `doc/decision/26.311-two-gates-in-make-check-that-nobody-had-run.md`.

### 26.312 The same omission, one document over

Moved to `doc/decision/26.312-the-same-omission-one-document-over.md`.

### 26.313 An empty sweep, recorded because it is one

Moved to `doc/decision/26.313-an-empty-sweep-recorded-because-it-is-one.md`.

### 26.314 `[secret]` erased in one backend of four

Moved to `doc/decision/26.314-secret-erased-in-one-backend-of-four.md`.

### 26.315 One rule read from both ends, and a set counting the wrong thing

Moved to `doc/decision/26.315-one-rule-read-from-both-ends-and-a-set-counting-the-wrong-thing.md`.

### 26.316 An eraser that erased nothing, and one that erased too much

Moved to `doc/decision/26.316-an-eraser-that-erased-nothing-and-one-that-erased-too-much.md`.

### 26.317 The fuzz harness could not have caught it, twice over

Moved to `doc/decision/26.317-the-fuzz-harness-could-not-have-caught-it-twice-over.md`.

### 26.318 Opening the gates, and a sweep that measured nothing

Moved to `doc/decision/26.318-opening-the-gates-and-a-sweep-that-measured-nothing.md`.

### 26.319 Two skips in a row, each right on its own

Moved to `doc/decision/26.319-two-skips-in-a-row-each-right-on-its-own.md`.

### 26.320 The gap that was written down, and a wild pointer behind it

Moved to `doc/decision/26.320-the-gap-that-was-written-down-and-a-wild-pointer-behind-it.md`.

### 26.321 The fix with no test, found by listing them

Moved to `doc/decision/26.321-the-fix-with-no-test-found-by-listing-them.md`.

### 26.322 What the fuzzers found the moment they could see

Moved to `doc/decision/26.322-what-the-fuzzers-found-the-moment-they-could-see.md`.

### 26.323 CI had been red for five days, and nobody had looked

Moved to `doc/decision/26.323-ci-had-been-red-for-five-days-and-nobody-had-looked.md`.

### 26.324 The other reading of the layout, never fuzzed

Moved to `doc/decision/26.324-the-other-reading-of-the-layout-never-fuzzed.md`.

### 26.325 C++ was the backend nobody fuzzed, and it had two

Moved to `doc/decision/26.325-c-was-the-backend-nobody-fuzzed-and-it-had-two.md`.

### 26.326 Two empty sweeps and a detector worth keeping

Moved to `doc/decision/26.326-two-empty-sweeps-and-a-detector-worth-keeping.md`.

### 26.327 A vocabulary for text protocols, to be designed

Moved to `doc/decision/26.327-a-vocabulary-for-text-protocols-to-be-designed.md`.

### 26.328 The harness that could not call the accessor it was for

Moved to `doc/decision/26.328-the-harness-that-could-not-call-the-accessor-it-was-for.md`.

### 26.329 A token set, and the line it did not cross

Moved to `doc/decision/26.329-a-token-set-and-the-line-it-did-not-cross.md`.

### 26.331 What converting smtp and http to a token set actually cost

Moved to `doc/decision/26.331-what-converting-smtp-and-http-to-a-token-set-actually-cost.md`.

### 26.332 A text number with a point, and the reason that was refused

Moved to `doc/decision/26.332-a-text-number-with-a-point-and-the-reason-that-was-refused.md`.

### 26.333 The scaled number's only asker cannot use it (until 0057)

Moved to `doc/decision/26.333-the-scaled-number-s-only-asker-cannot-use-it-until-0057.md`.

### 26.334 A non-consuming dispatch: what is known before starting

Moved to `doc/decision/26.334-a-non-consuming-dispatch-what-is-known-before-starting.md`.

### 26.335 What the text-vocabulary run left open

Moved to `doc/decision/26.335-what-the-text-vocabulary-run-left-open.md`.

### 26.336 A dispatch that does not consume what it reads

Moved to `doc/decision/26.336-a-dispatch-that-does-not-consume-what-it-reads.md`.

### 26.337 json's number: unblocked, and not converted

Moved to `doc/decision/26.337-json-s-number-unblocked-and-not-converted.md`.

### 26.338 The walker validates the arm a variant selects

Moved to `doc/decision/26.338-the-walker-validates-the-arm-a-variant-selects.md`.

### 26.339 The bounds policy: two rules, and json converted

Moved to `doc/decision/26.339-the-bounds-policy-two-rules-and-json-converted.md`.

### 26.340 What the dissector shows as characters, and where that stops

Moved to `doc/decision/26.340-what-the-dissector-shows-as-characters-and-where-that-stops.md`.

### 26.341 The INDEXES section, loaded at last -- and it was two gaps

Moved to `doc/decision/26.341-the-indexes-section-loaded-at-last-and-it-was-two-gaps.md`.

### 26.342 The `count=` lines the walk was not answering

Moved to `doc/decision/26.342-the-count-lines-the-walk-was-not-answering.md`.

### 26.343 A `tlv` region's items, and the image that could not describe them

Moved to `doc/decision/26.343-a-tlv-region-s-items-and-the-image-that-could-not-describe-them.md`.

### 26.344 The C walker's `tlv` and `indexed` counts

Moved to `doc/decision/26.344-the-c-walker-s-tlv-and-indexed-counts.md`.

### 26.345 A stale sentence that read as a design limit

Moved to `doc/decision/26.345-a-stale-sentence-that-read-as-a-design-limit.md`.

### 26.346 A field that was `none` in every image ever written

Moved to `doc/decision/26.346-a-field-that-was-none-in-every-image-ever-written.md`.

### 26.330 Text encoding, scoped and named by the data

Moved to `doc/decision/26.330-text-encoding-scoped-and-named-by-the-data.md`.

### 26.347 Encoding was the odd one out, and endian had solved both halves

Moved to `doc/decision/26.347-encoding-was-the-odd-one-out-and-endian-had-solved-both-halves.md`.

### 26.348 An encoding the data names: the rules, and the readers still to come

Moved to `doc/decision/26.348-an-encoding-the-data-names-the-rules-and-the-readers-still-to-come.md`.

### 26.349 Asking the two walkers about the corpus, and what it found

Moved to `doc/decision/26.349-asking-the-two-walkers-about-the-corpus-and-what-it-found.md`.

### 26.350 The C walker validates a token set, and the bug was upside down

Moved to `doc/decision/26.350-the-c-walker-validates-a-token-set-and-the-bug-was-upside-down.md`.

### 26.351 The encoding the message names, in both walkers

Moved to `doc/decision/26.351-the-encoding-the-message-names-in-both-walkers.md`.

### 26.352 The fixed-count half, and the two faults found reaching it

Moved to `doc/decision/26.352-the-fixed-count-half-and-the-two-faults-found-reaching-it.md`.

### 26.353 `tonumber` is Lua's rule, not situ's, and the clamp was one symptom

Moved to `doc/decision/26.353-tonumber-is-lua-s-rule-not-situ-s-and-the-clamp-was-one-symptom.md`.

### 26.354 The C walker learns which arm a discriminant selects

Moved to `doc/decision/26.354-the-c-walker-learns-which-arm-a-discriminant-selects.md`.

### 26.355 Two refusals left in the C walker, and one of them is the answer

Moved to `doc/decision/26.355-two-refusals-left-in-the-c-walker-and-one-of-them-is-the-answer.md`.

### 26.356 One byte has no byte order, and one question that is not mine

Moved to `doc/decision/26.356-one-byte-has-no-byte-order-and-one-question-that-is-not-mine.md`.

### 26.357 A stuffing code's constant, and the fourth codec nobody had measured

Moved to `doc/decision/26.357-a-stuffing-code-s-constant-and-the-fourth-codec-nobody-had-measured.md`.

### 26.358 The two grammars agreed about names and disagreed about the language

Moved to `doc/decision/26.358-the-two-grammars-agreed-about-names-and-disagreed-about-the-language.md`.

### 26.359 A bounded pad, and the floor that was not a placement

Moved to `doc/decision/26.359-a-bounded-pad-and-the-floor-that-was-not-a-placement.md`.

### 26.360 0046's cost, re-measured before building it

Moved to `doc/decision/26.360-0046-s-cost-re-measured-before-building-it.md`.

### 26.361 Expansion in bits, and two of the three sub-byte codes

Moved to `doc/decision/26.361-expansion-in-bits-and-two-of-the-three-sub-byte-codes.md`.

### 26.362 `--define`, and why it edits the source rather than the tree

Moved to `doc/decision/26.362-define-and-why-it-edits-the-source-rather-than-the-tree.md`.

### 26.363 Asking the two walkers WHY, and the BCD the C walk never had

Moved to `doc/decision/26.363-asking-the-two-walkers-why-and-the-bcd-the-c-walk-never-had.md`.

### 26.364 The editor says which field the schema refuses over

Moved to `doc/decision/26.364-the-editor-says-which-field-the-schema-refuses-over.md`.

### 26.365 Reading the diagnostics nobody produces

Moved to `doc/decision/26.365-reading-the-diagnostics-nobody-produces.md`.

### 26.366 One refusal, two doors, and a label that knew one of them

Moved to `doc/decision/26.366-one-refusal-two-doors-and-a-label-that-knew-one-of-them.md`.

### 26.367 A coverage span that was short, and one that was not there

Moved to `doc/decision/26.367-a-coverage-span-that-was-short-and-one-that-was-not-there.md`.

### 26.368 A codec the compiler describes, declines, and then names anyway

Moved to `doc/decision/26.368-a-codec-the-compiler-describes-declines-and-then-names-anyway.md`.

### 26.369 The loop that runs at the top of a byte

Moved to `doc/decision/26.369-the-loop-that-runs-at-the-top-of-a-byte.md`.

### 26.370 A byte has no byte order, said twice and not a third time

Moved to `doc/decision/26.370-a-byte-has-no-byte-order-said-twice-and-not-a-third-time.md`.

### 26.371 A checksum narrower than a byte, and seven generators

Moved to `doc/decision/26.371-a-checksum-narrower-than-a-byte-and-seven-generators.md`.

### 26.372 The stored value of a checksum narrower than a byte

Moved to `doc/decision/26.372-the-stored-value-of-a-checksum-narrower-than-a-byte.md`.

### 26.373 One bit at a time, checked three ways

Moved to `doc/decision/26.373-one-bit-at-a-time-checked-three-ways.md`.

### 26.375 The bit order two backends read the other way

Moved to `doc/decision/26.375-the-bit-order-two-backends-read-the-other-way.md`.

### 26.374 The span a byte range cannot say

Moved to `doc/decision/26.374-the-span-a-byte-range-cannot-say.md`.

### 26.376 example/usb, and what three bytes took

Moved to `doc/decision/26.376-example-usb-and-what-three-bytes-took.md`.

### 26.377 `when`: the construct, and the two descriptions that carry it

Moved to `doc/decision/26.377-when-the-construct-and-the-two-descriptions-that-carry-it.md`.

### 26.378 The messages an image carries, and who runs them

Moved to `doc/decision/26.378-the-messages-an-image-carries-and-who-runs-them.md`.

### 26.379 Expert info, which is what a `when` already was

Moved to `doc/decision/26.379-expert-info-which-is-what-a-when-already-was.md`.

### 26.380 The messages sibling, in C

Moved to `doc/decision/26.380-the-messages-sibling-in-c.md`.

### 26.381 The other three backends, and one number in four spellings

Moved to `doc/decision/26.381-the-other-three-backends-and-one-number-in-four-spellings.md`.

### 26.382 A refusal, in all six descriptions at once

Moved to `doc/decision/26.382-a-refusal-in-all-six-descriptions-at-once.md`.

### 26.383 Which member refused, in C++ -- and what comparing two backends found

Moved to `doc/decision/26.383-which-member-refused-in-c-and-what-comparing-two-backends-found.md`.

### 26.384 The same identity in Rust, and a fault the comparison found twice more

Moved to `doc/decision/26.384-the-same-identity-in-rust-and-a-fault-the-comparison-found-twice-more.md`.

### 26.385 The identity in Python, and the coincidence that passed a sabotage

Moved to `doc/decision/26.385-the-identity-in-python-and-the-coincidence-that-passed-a-sabotage.md`.

### 26.386 `parameter`: the construct, and a guard that guarded nothing

Moved to `doc/decision/26.386-parameter-the-construct-and-a-guard-that-guarded-nothing.md`.

### 26.387 A note would have been worse than a refusal

Moved to `doc/decision/26.387-a-note-would-have-been-worse-than-a-refusal.md`.

### 26.388 The README rule, made mechanical -- and what it found

Moved to `doc/decision/26.388-the-readme-rule-made-mechanical-and-what-it-found.md`.

### 26.389 `situ verify` says what the schema says

Moved to `doc/decision/26.389-situ-verify-says-what-the-schema-says.md`.

### 26.390 Refusing four backends left the fifth description emitting it

Moved to `doc/decision/26.390-refusing-four-backends-left-the-fifth-description-emitting-it.md`.

### 26.391 The wire signature names an argument, and one question it raises

Moved to `doc/decision/26.391-the-wire-signature-names-an-argument-and-one-question-it-raises.md`.

### 26.392 The dissector takes its argument from a preference

Moved to `doc/decision/26.392-the-dissector-takes-its-argument-from-a-preference.md`.

### 26.393 A Python view takes its arguments, and the chain that counted them

Moved to `doc/decision/26.393-a-python-view-takes-its-arguments-and-the-chain-that-counted-them.md`.

### 26.394 `situ verify` takes the argument, and where the refusal goes

Moved to `doc/decision/26.394-situ-verify-takes-the-argument-and-where-the-refusal-goes.md`.

### 26.395 A Rust view takes its arguments

Moved to `doc/decision/26.395-a-rust-view-takes-its-arguments.md`.

### 26.396 A C++ view takes its arguments, and a probe that proved half

Moved to `doc/decision/26.396-a-c-view-takes-its-arguments-and-a-probe-that-proved-half.md`.

### 26.397 A C view takes its arguments, by a tail rather than a wrapper

Moved to `doc/decision/26.397-a-c-view-takes-its-arguments-by-a-tail-rather-than-a-wrapper.md`.

### 26.398 A field and a method of one name, where the field is right

Moved to `doc/decision/26.398-a-field-and-a-method-of-one-name-where-the-field-is-right.md`.

### 26.399 A generated header that did not compile, found in passing

Moved to `doc/decision/26.399-a-generated-header-that-did-not-compile-found-in-passing.md`.

### 26.404 `situc explain` places a member that occupies nothing

Moved to `doc/decision/26.404-situc-explain-places-a-member-that-occupies-nothing.md`.

### 26.400 A refusal test whose population went empty, and its two detectors

Moved to `doc/decision/26.400-a-refusal-test-whose-population-went-empty-and-its-two-detectors.md`.

### 26.401 A refusal message that outlived what it refused

Moved to `doc/decision/26.401-a-refusal-message-that-outlived-what-it-refused.md`.

### 26.403 Both walkers take the argument, and where each one puts it

Moved to `doc/decision/26.403-both-walkers-take-the-argument-and-where-each-one-puts-it.md`.

### 26.402 The corpus struct costs more than 0050 says, and the tree has the precedent

Moved to `doc/decision/26.402-the-corpus-struct-costs-more-than-0050-says-and-the-tree-has-the-precedent.md`.

### 26.407 Skipping the struct rather than the schema, in checks and fuzz

Moved to `doc/decision/26.407-skipping-the-struct-rather-than-the-schema-in-checks-and-fuzz.md`.

### 26.408 A uniform tail is a rule with two halves, and only one was applied

Moved to `doc/decision/26.408-a-uniform-tail-is-a-rule-with-two-halves-and-only-one-was-applied.md`.

### 26.716 A gate that prints a finding and passes

Moved to
`doc/decision/26.716-a-gate-that-prints-a-finding-and-passes.md`.

### 26.717 The thunk that reached one walker of two

Moved to `doc/decision/26.717-the-thunk-that-reached-one-walker-of-two.md`.

### 26.718 The harness overwrote the image it was comparing against

Moved to
`doc/decision/26.718-the-harness-overwrote-the-image-it-was-comparing-against.md`.

### 26.719 The program walked a message nobody gave it

Moved to
`doc/decision/26.719-the-program-walked-a-message-nobody-gave-it.md`.

### 26.720 The sweep compiled a driver for every packet

Moved to
`doc/decision/26.720-the-sweep-compiled-a-driver-for-every-packet.md`.

### 26.721 What the two walkers read, asked over the corpus

Moved to
`doc/decision/26.721-what-the-two-walkers-read-asked-over-the-corpus.md`.

### 26.722 The image ceilings beside the message ones

Moved to
`doc/decision/26.722-the-image-ceilings-beside-the-message-ones.md`.

### 26.723 The floor 26.693 removed was also a bounds guard

Moved to
`doc/decision/26.723-the-floor-was-also-a-bounds-guard.md`.

### 26.724 The run walk credited a constraint it could not enforce

Moved to
`doc/decision/26.724-the-run-walk-credited-a-constraint-it-could-not-enforce.md`.

### 26.725 The framing layer had no corpus-wide execution

Moved to
`doc/decision/26.725-the-framing-layer-had-no-corpus-wide-execution.md`.

### 26.726 `have + 1` discarded the total the walk already had

Moved to
`doc/decision/26.726-have-plus-one-discarded-the-total-the-walk-had.md`.

### 26.727 The counted run the tree did not have

Moved to
`doc/decision/26.727-the-counted-run-the-tree-did-not-have.md`.

### 26.728 Rust's frame layer was the one nothing compiled

Moved to
`doc/decision/26.728-only-c-s-frame-layer-was-ever-compiled.md`.

### 26.729 C framed a TLV region at zero bytes, and the Reader looped

Moved to
`doc/decision/26.729-c-framed-a-tlv-region-at-zero-bytes.md`.

### 26.730 The pad term shortened the answer to what had arrived

Moved to
`doc/decision/26.730-the-pad-term-shortened-the-answer-to-what-arrived.md`.

### 26.731 Three emitters gained C's pad branch

Moved to
`doc/decision/26.731-three-emitters-gained-c-s-pad-branch.md`.

### 26.732 Rust framed to a different ceiling

Moved to
`doc/decision/26.732-rust-framed-to-a-different-ceiling.md`.

### 26.733 C answered zero elements for a run it could not count

Moved to
`doc/decision/26.733-c-answered-zero-elements-for-a-run-it-could-not-count.md`.

### 26.734 A counted run of fixed-size records was framed as one

Moved to
`doc/decision/26.734-a-counted-run-of-fixed-records-was-framed-as-one.md`.

### 26.735 Validate held a varint run against how far it reached

Moved to
`doc/decision/26.735-validate-held-a-varint-run-against-how-far-it-reached.md`.

### 26.736 A `[remaining]` run dropped what it could not divide

Moved to
`doc/decision/26.736-a-remaining-run-dropped-what-it-could-not-divide.md`.

### 26.737 Nothing validated a `tlv` region

Moved to `doc/decision/26.737-nothing-validated-a-tlv-region.md`.

### 26.738 `unknown = error` was the default, and nothing enforced it

Moved to
`doc/decision/26.738-unknown-error-was-the-default-and-nothing-enforced-it.md`.

### 26.739 Rust's `check_which` named a member that passed

Moved to
`doc/decision/26.739-rust-check-which-named-a-member-that-passed.md`.

### 26.740 `duplicate_tags = error` was the default, and nothing enforced it

Moved to
`doc/decision/26.740-duplicate-tags-error-was-the-default-and-nothing-enforced-it.md`.

### 26.741 `ordering` meant nothing, and made a region canonical

Moved to
`doc/decision/26.741-ordering-meant-nothing-and-made-a-region-canonical.md`.

### 26.742 A run of varints the frame sizes is walked to its end

Moved to
`doc/decision/26.742-a-run-of-varints-the-frame-sizes-is-walked.md`.

### 26.743 The corpus differential asks `required`

Moved to `doc/decision/26.743-the-corpus-differential-asks-required.md`.

### 26.744 A run counted by arithmetic was framed as one record

Moved to
`doc/decision/26.744-a-run-counted-by-arithmetic-was-framed-as-one.md`.

### 26.745 A run ended by `remaining` was framed

Moved to `doc/decision/26.745-a-run-ended-by-remaining-was-framed.md`.

### 26.746 A versioned field the frame cut short validated

Moved to
`doc/decision/26.746-a-versioned-field-the-frame-cut-short-validated.md`.

### 26.747 A C++ arm accessor read its discriminant past the view

Moved to
`doc/decision/26.747-a-cpp-arm-read-its-discriminant-past-the-view.md`.

### 26.748 A Python module named `NO_CHECK` before importing it

Moved to
`doc/decision/26.748-a-python-module-named-no-check-before-importing-it.md`.

### 26.749 C named an offset function no variant has

Moved to `doc/decision/26.749-c-named-an-offset-function-no-variant-has.md`.

### 26.750 The gated byte probe asked for readers the backends split on

Moved to
`doc/decision/26.750-the-gated-byte-probe-asked-for-readers-backends-split-on.md`.

### 26.751 A bound read a later run's element past the view

Moved to
`doc/decision/26.751-a-bound-read-a-later-run-s-element-past-the-view.md`.

### 26.752 Two backends gain the gated readers they lacked

Moved to
`doc/decision/26.752-two-backends-gain-the-gated-readers-they-lacked.md`.

### 26.753 C's `required` read a discriminant that had not arrived

Moved to
`doc/decision/26.753-c-s-required-read-a-discriminant-that-had-not-arrived.md`.
Its closing note is settled by 26.922: over no bytes the answer is the peek's byte.

### 26.754 A UDP sum of zero is sent as all ones

Moved to `doc/decision/26.754-a-udp-sum-of-zero-is-sent-as-all-ones.md`.

### 26.755 The C walker answers a relation

Moved to `doc/decision/26.755-the-c-walker-answers-a-relation.md`.

### 26.756 `octal` is a radix

Moved to `doc/decision/26.756-octal-is-a-radix.md`.

### 26.757 A member after a terminated run was framed from the terminator

Moved to
`doc/decision/26.757-a-member-after-a-terminated-run-was-framed-from-the-terminator.md`.

### 26.758 Nothing is asked after a region whose run is sized inside it

Moved to
`doc/decision/26.758-nothing-is-asked-after-a-region-whose-run-is-sized-inside-it.md`.

### 26.759 A region measured from inside places nothing after it

Moved to
`doc/decision/26.759-a-region-measured-from-inside-places-nothing-after-it.md`.

### 26.760 An arm inside a sealed region is guarded

Moved to `doc/decision/26.760-an-arm-inside-a-sealed-region-is-guarded.md`.

### 26.761 A nested struct inside a sealed region is compared

Moved to
`doc/decision/26.761-a-nested-struct-inside-a-sealed-region-is-compared.md`.

### 26.762 An encoding source is not a nested namesake

Moved to
`doc/decision/26.762-an-encoding-source-is-not-a-nested-namesake.md`.

### 26.763 Nothing inside a sealed arm is read unguarded

Moved to
`doc/decision/26.763-nothing-inside-a-sealed-arm-is-read-unguarded.md`.

### 26.764 A versioned member inside a sealed region

Moved to `doc/decision/26.764-a-versioned-member-inside-a-sealed-region.md`.

### 26.765 A covered versioned setter does both

Moved to `doc/decision/26.765-a-covered-versioned-setter-does-both.md`.

### 26.766 A message is as long as its version

Moved to `doc/decision/26.766-a-message-is-as-long-as-its-version.md`.

### 26.767 A driver's setter stays in the frame

Moved to `doc/decision/26.767-a-driver-setter-stays-in-the-frame.md`.

### 26.768 A versioned tail behind a variable member

Moved to `doc/decision/26.768-a-versioned-tail-behind-a-variable-member.md`.

### 26.769 The dissector frames by version

Moved to `doc/decision/26.769-the-dissector-frames-by-version.md`.

### 26.770 A placed versioned member stays in the frame

Moved to `doc/decision/26.770-a-placed-versioned-member-stays-in-the-frame.md`.

### 26.771 A tag over a versioned region covers its version

Moved to `doc/decision/26.771-a-tag-over-a-versioned-region.md`.

### 26.772 Append-only orders every member

Moved to `doc/decision/26.772-append-only-orders-every-member.md`.

### 26.773 A ratio region expands its fixed bytes too

Moved to `doc/decision/26.773-a-ratio-region-doubles-its-constant.md`.

### 26.774 A coded region is as long as its version

Moved to `doc/decision/26.774-a-coded-region-is-as-long-as-its-version.md`.

### 26.775 One set of hooks for every driver

Moved to `doc/decision/26.775-one-set-of-hooks-for-every-driver.md`.

### 26.776 A coded region must fit the frame

Moved to `doc/decision/26.776-a-coded-region-must-fit-the-frame.md`.

### 26.777 The selected arm must fit the frame

Moved to `doc/decision/26.777-the-selected-arm-must-fit-the-frame.md`.

### 26.778 A varint must be whole

Moved to `doc/decision/26.778-a-varint-must-be-whole.md`.

### 26.779 `validate` walks a run in an arm

Moved to `doc/decision/26.779-validate-walks-a-run-in-an-arm.md`.

### 26.780 No arm accessor reads one record of a run

Moved to `doc/decision/26.780-no-arm-accessor-reads-one-record-of-a-run.md`.

### 26.781 A run an arm ends by condition or delimiter compiles

Moved to `doc/decision/26.781-an-ended-run-in-an-arm-compiles.md`.

### 26.782 `[remaining]` in an arm must be last in its frame

Moved to `doc/decision/26.782-remaining-in-an-arm-is-last.md`.

### 26.783 A `[remaining]` run in an arm is walked

Moved to `doc/decision/26.783-a-remaining-run-in-an-arm-is-walked.md`.

### 26.784 `max N` on a `while` run is N elements in Python too

Moved to `doc/decision/26.784-a-while-cap-is-n-elements-in-python.md`.

### 26.785 The tail after an arm's `while` or delimited run

Moved to `doc/decision/26.785-the-tail-after-an-ended-run-in-an-arm.md`.

### 26.786 A run of a recursive element in an arm is walked

Moved to `doc/decision/26.786-a-recursive-run-in-an-arm-is-walked.md`.

### 26.787 The C walker walks a run of records a terminator ends

Moved to `doc/decision/26.787-the-c-walker-walks-a-terminated-run.md`.

### 26.788 The map says a member after an arm's ended run has no setter

Moved to `doc/decision/26.788-the-map-row-for-an-ended-run-in-an-arm.md`.

### 26.789 `validate` validates every element of a run of structs

Moved to `doc/decision/26.789-a-run-validates-its-elements.md`.

### 26.790 A run of structs in a variant arm validates its elements

Moved to `doc/decision/26.790-an-arms-run-validates-its-elements.md`.

### 26.791 A run of a recursive element validates its elements

Moved to `doc/decision/26.791-a-recursive-element-is-validated.md`.

### 26.792 An `indexed` region's elements are validated

Moved to `doc/decision/26.792-an-indexed-regions-elements-are-validated.md`.

### 26.793 Both walkers hold a counted run of one-size records to the frame

Moved to `doc/decision/26.793-a-run-of-one-size-records-fits-in-the-walkers.md`.

### 26.794 A struct that takes an argument cannot name itself yet

Moved to `doc/decision/26.794-a-struct-taking-an-argument-cannot-name-itself.md`.

### 26.795 A parent supplies a child's arguments, by name, at the member

Moved to `doc/decision/0068-a-parent-supplies-a-child-s-arguments.md`.

### 26.796 A block hid its members from the parameter rules

Moved to `doc/decision/26.796-a-block-hid-members-from-the-parameter-rules.md`.

### 26.797 0068 step 1: the arguments are parsed and checked

Moved to `doc/decision/26.797-0068-step-1-arguments-parsed-and-checked.md`.

### 26.798 A constraint's bound may name a `parameter`

Moved to `doc/decision/26.798-a-bound-may-name-a-parameter.md`.

### 26.799 0068 step 2: a nested member takes its arguments

Moved to `doc/decision/26.799-0068-step-2-a-nested-member-takes-arguments.md`.

### 26.800 A nested member the frame cuts short is BOUNDS in both walkers

Moved to `doc/decision/26.800-a-cut-nested-member-is-bounds-in-the-walkers.md`.

### 26.801 0068 step 3: a run hands every element its arguments

Moved to `doc/decision/26.801-0068-step-3-a-run-hands-its-elements-arguments.md`.

### 26.802 0068 step 4: a variant arm hands its member the arguments

Moved to `doc/decision/26.802-0068-step-4-an-arm-hands-its-member-arguments.md`.

### 26.803 The dissector declines a member its parent hands arguments

Moved to `doc/decision/26.803-the-dissector-declines-an-argued-member.md`.

### 26.804 0068 step 6: the dissector hands a nested member its arguments

Moved to `doc/decision/26.804-0068-step-6-the-dissector-hands-a-child-its-arguments.md`.

### 26.805 A bound on a `parameter` itself builds, and no backend checks it

Moved to `doc/decision/26.805-a-parameter-takes-no-value-rule.md`.

### 26.806 A member named `e` compiles in C++

Moved to `doc/decision/26.806-a-member-named-e-compiles-in-cpp.md`.

### 26.807 C names what a parent hands a child

Moved to `doc/decision/26.807-c-names-what-a-parent-hands-a-child.md`.

### 26.808 A dissector's extent counts a `parameter` as nothing

Moved to `doc/decision/26.808-a-dissector-extent-spans-no-parameter.md`.

### 26.809 0068 step 6: the dissector hands a run its arguments

Moved to `doc/decision/26.809-0068-step-6-the-dissector-hands-a-run-its-arguments.md`.

### 26.810 An arm's interior is not behind its own variant

Moved to `doc/decision/26.810-an-arm-s-interior-is-not-behind-its-variant.md`.

### 26.811 An argued member inside a `positional` or `authenticated` block

Moved to `doc/decision/26.811-a-block-s-member-takes-its-arguments.md`.

### 26.812 A nested member takes the parent's own parameter

Moved to
`doc/decision/26.812-a-nested-member-takes-the-parent-s-own-parameter.md`.

### 26.813 An extent that is all argument left `view` unused

Moved to
`doc/decision/26.813-an-extent-that-is-all-argument-left-view-unused.md`.

### 26.814 A divided run's `_count` took no argument

Moved to
`doc/decision/26.814-a-divided-run-s-count-took-no-argument.md`.

### 26.815 A counted run hands its elements the parent's parameter

Moved to
`doc/decision/26.815-a-counted-run-hands-its-elements-the-parent-s-parameter.md`.

### 26.816 A stale installed runtime shadows the tree's, and nothing said so

Moved to
`doc/decision/26.816-a-stale-installed-runtime-shadows-the-tree-s.md`.

### 26.817 A signature that derives its own offset needs the argument

Moved to
`doc/decision/26.817-a-signature-that-derives-its-own-offset.md`.

### 26.818 A setter for a `parameter` wrote a real byte

Moved to
`doc/decision/26.818-a-setter-for-a-parameter-wrote-a-real-byte.md`.

### 26.819 0068's region refusal is load-bearing, measured

Moved to `doc/decision/26.819-the-region-refusal-is-load-bearing.md`.

### 26.820 The differ asked for a setter for a `parameter`

Moved to
`doc/decision/26.820-the-differ-asked-for-a-setter-for-a-parameter.md`.

### 26.821 Three more backends wrote the parameter

Moved to
`doc/decision/26.821-three-more-backends-wrote-the-parameter.md`.

### 26.822 The advisor is complete, and the aim is wider than its catalog

Moved to
`doc/decision/26.822-the-advisor-is-complete-and-the-aim-is-wider.md`.

### 26.823 The derived codecs are fuzzed by nothing

Moved to
`doc/decision/26.823-the-derived-codecs-are-fuzzed-by-nothing.md`.

### 26.824 Three rows for the advisor, and what each one may not claim

Moved to
`doc/decision/26.824-three-rows-for-the-advisor.md`.

### 26.825 The remedies the advisor does not cost

Moved to
`doc/decision/26.825-the-remedies-the-advisor-does-not-cost.md`.

### 26.826 A decoder was only ever fed its own encoder's output

Moved to
`doc/decision/26.826-a-decoder-was-only-ever-fed-its-own-encoder.md`.

### 26.827 No tier-1 codec's capacity branch was ever taken

Moved to
`doc/decision/26.827-no-tier-one-capacity-branch-was-ever-taken.md`.

### 26.828 Three clauses true of the case that motivated them

Moved to
`doc/decision/26.828-three-clauses-true-of-the-case-that-motivated-them.md`.

### 26.829 The fourth artifact reached one language

Moved to
`doc/decision/26.829-the-fourth-artifact-reached-one-language.md`.

### 26.831 The first of `gen-checks`' nine kinds, in Python

Moved to
`doc/decision/26.831-the-first-of-gen-checks-nine-kinds-in-python.md`.

### 26.832 A check that asks what the bytes mean

Moved to
`doc/decision/26.832-a-check-that-asks-what-the-bytes-mean.md`.

### 26.833 A tlv tag ignores its struct's byte order marker

Moved to
`doc/decision/26.833-a-tlv-tag-ignores-its-struct-s-byte-order-marker.md`.

### 26.834 The check that locates a nested member

Moved to
`doc/decision/26.834-the-check-that-locates-a-nested-member.md`.

### 26.841 The same omission at the struct a walk starts from

Moved to
`doc/decision/26.841-the-same-omission-at-the-struct-a-walk-starts-from.md`.

### 26.930 A run ends before any of its terminators

Moved to `doc/decision/26.930-a-run-ends-before-any-of-its-terminators.md`.

### 26.931 The dissector walks a run of records to its terminator

Moved to `doc/decision/26.931-the-dissector-walks-a-run-of-records.md`.

### 26.932 The dissector walks a varint, and a count of records

Moved to `doc/decision/26.932-the-dissector-walks-a-varint.md`.

### 26.933 A dissector arm is read as its member would be

Moved to `doc/decision/26.933-a-dissector-arm-is-read-as-its-member.md`.

### 26.934 A dissector extent reads a field it has walked past

Moved to `doc/decision/26.934-a-dissector-extent-reads-what-it-passed.md`.

### 26.935 The dissector walks a run of varints

Moved to `doc/decision/26.935-the-dissector-walks-a-run-of-varints.md`.

### 26.936 The dissector follows a recursion to its depth

Moved to `doc/decision/26.936-the-dissector-follows-a-recursion.md`.

### 26.937 The dissector walks a tlv region's items

Moved to `doc/decision/26.937-the-dissector-walks-tlv-items.md`.

### 26.938 The dissector reads JSON

Moved to `doc/decision/26.938-the-dissector-reads-json.md`.

### 26.939 The dissector reads an unsigned field of up to eight bytes

Moved to `doc/decision/26.939-the-dissector-reads-a-wide-unsigned-field.md`.

### 26.940 The dissector renders a size's bit operators from its tree

Moved to `doc/decision/26.940-the-dissector-renders-bits-from-the-tree.md`.

### 26.941 The dissector shows the number a varint spells

Moved to `doc/decision/26.941-the-dissector-shows-a-varint-s-number.md`.

### 26.942 A varint's value is held to 64 bits by every reader

Moved to `doc/decision/26.942-a-varint-is-held-to-64-bits.md`.

### 26.943 A sealed region's nonce and key are in the capability map

Moved to `doc/decision/26.943-a-sealed-regions-nonce-and-key-are-in-the-map.md`.

### 26.944 A nested struct's value is the extent measured

Moved to `doc/decision/26.944-a-nested-structs-value-is-the-extent-measured.md`.

### 26.945 The walkers' identity divergences had closed

Moved to `doc/decision/26.945-the-walkers-identity-divergences-had-closed.md`.

### 26.946 `required` reads every length that is readable

Moved to `doc/decision/26.946-required-reads-every-length-that-is-readable.md`.

### 26.947 A versioned arm frames as absent

Moved to `doc/decision/26.947-a-versioned-arm-frames-as-absent.md`.

### 26.948 A `[padded]` text number's digits stop at a NUL or a space

Moved to `doc/decision/26.948-a-padded-text-numbers-digits-stop-at-a-nul-or-space.md`.

### 26.949 A text number's `sum` adds its characters

Moved to `doc/decision/26.949-a-text-numbers-sum-adds-its-characters.md`.

### 26.950 A version is read once its own bytes arrive

Moved to `doc/decision/26.950-a-version-is-read-once-its-own-bytes-arrive.md`.

### 26.951 A delimited octal number reached the C generator

Moved to `doc/decision/26.951-a-delimited-octal-number-reached-the-c-generator.md`.

### 26.952 An early answer owes what follows

Moved to `doc/decision/26.952-an-early-answer-owes-what-follows.md`.

### 26.953 A fixed-width `[minimal]` number compiled nowhere in C++

Moved to `doc/decision/26.953-a-fixed-width-minimal-number-in-c-plus-plus.md`.

### 26.954 A signed varint run in the differential

Moved to `doc/decision/26.954-a-signed-varint-run-in-the-differential.md`.

### 26.955 Several delimiters may be quoted or escaped

Moved to `doc/decision/26.955-several-delimiters-may-be-quoted-or-escaped.md`.

### 26.956 A negative value shifted or divided

Moved to `doc/decision/26.956-a-negative-value-shifted-or-divided.md`.

### 26.957 An arm behind a sized member, in the C walker

Moved to `doc/decision/26.957-an-arm-behind-a-sized-member-in-the-c-walker.md`.

### 26.958 A TLV item may be its tag alone

Moved to `doc/decision/26.958-a-tlv-item-may-be-its-tag-alone.md`.

### 26.959 A placed scalar reads as its number

Moved to `doc/decision/26.959-a-placed-scalar-reads-as-its-number.md`.

### 26.960 The dissector assembles a bit field by its bit order

Moved to `doc/decision/26.960-the-dissector-assembles-a-bit-field-by-its-bit-order.md`.

### 26.961 A struct takes its byte order from its caller's marker

Moved to `doc/decision/26.961-a-struct-takes-its-byte-order-from-its-caller-s-marker.md`.

### 26.962 A region whose codec adds a count has a length

Moved to `doc/decision/26.962-a-region-whose-codec-adds-a-count-has-a-length.md`.

### 26.963 The dissector follows a byte-order marker

Moved to `doc/decision/26.963-the-dissector-follows-a-byte-order-marker.md`.

### 26.964 A marker that states neither order is refused

Moved to `doc/decision/26.964-a-marker-that-states-neither-order-is-refused.md`.

### 26.965 The dissector measures a coded region

Moved to `doc/decision/26.965-the-dissector-measures-a-coded-region.md`.

### 26.966 A codec places nothing after it, whatever came first

Moved to `doc/decision/26.966-a-codec-places-nothing-after-it-whatever-came-first.md`.

### 26.967 Validate reaches a member placed by `at`

Moved to `doc/decision/26.967-validate-reaches-a-member-placed-by-at.md`.

### 26.968 A member placed by `at` takes arguments

Moved to `doc/decision/26.968-a-member-placed-by-at-takes-arguments.md`.

### 26.969 A TIFF directory through every generator

Moved to `doc/decision/26.969-a-tiff-directory-through-every-generator.md`.

### 26.970 An array in an arm reads a handed order

Moved to `doc/decision/26.970-an-array-in-an-arm-reads-a-handed-order.md`.

### 26.971 Validate reads an enum placed by `at`

Moved to `doc/decision/26.971-validate-reads-an-enum-placed-by-at.md`.

### 26.972 The doc draws no parameter

Moved to `doc/decision/26.972-the-doc-draws-no-parameter.md`.

### 26.973 A builder over a tail that ends the message

Moved to `doc/decision/26.973-a-builder-over-a-tail-that-ends-the-message.md`.

### 26.974 The differentials compare what a marker governs

Moved to `doc/decision/26.974-the-differentials-compare-what-a-marker-governs.md`.

### 26.975 A marker may name an order twice

Moved to `doc/decision/26.975-a-marker-may-name-an-order-twice.md`.

### 26.976 A located struct is reached as its struct

Moved to `doc/decision/26.976-a-located-struct-is-reached-as-its-struct.md`.

### 26.977 Generated C suites need no framework

Moved to `doc/decision/26.977-generated-c-suites-need-no-framework.md`.

### 26.978 The dissector shows a located struct's fields

Moved to `doc/decision/26.978-the-dissector-shows-a-located-struct-s-fields.md`.

### 26.979 A struct's own name is not a member

Moved to `doc/decision/26.979-a-struct-s-own-name-is-not-a-member.md`.

### 26.980 A `when` reads its frame

Moved to `doc/decision/26.980-a-when-reads-its-frame.md`.

### 26.981 A struct its frame holds exactly

Moved to `doc/decision/26.981-a-struct-its-frame-holds-exactly.md`.

### 26.982 A derived field the data places

Moved to `doc/decision/26.982-a-derived-field-the-data-places.md`.

### 26.983 A bound every command reads alike

Moved to `doc/decision/26.983-a-bound-every-command-reads-alike.md`.

### 26.984 A relation names a constant

Moved to `doc/decision/26.984-a-relation-names-a-constant.md`.

### 26.985 A run holds its keys in order

Moved to `doc/decision/26.985-a-run-holds-its-keys-in-order.md`.

### 26.986 A size reads remaining

Moved to `doc/decision/26.986-a-size-reads-remaining.md`.

### 26.987 gen-checks places a fixed wide run

Moved to `doc/decision/26.987-gen-checks-places-a-fixed-wide-run.md`.

### 26.988 The walkers read the order

Moved to `doc/decision/26.988-the-walkers-read-the-order.md`.

### 26.989 Wireshark says a run is out of order

Moved to `doc/decision/26.989-wireshark-says-a-run-is-out-of-order.md`.

### 26.990 A member called offsets

Moved to `doc/decision/26.990-a-member-called-offsets.md`.

### 26.991 Critical sections, as PNG does

Moved to `doc/decision/26.991-critical-sections-as-png-does.md`.

### 26.992 hull's agent protocol under verify

Moved to `doc/decision/26.992-hull-s-agent-protocol-under-verify.md`.

### 26.993 An argument may read remaining

Moved to `doc/decision/26.993-an-argument-may-read-remaining.md`.

### 26.994 The dissector takes a handed argument

Moved to `doc/decision/26.994-the-dissector-takes-a-handed-argument.md`.

### 26.995 A terminator is looked for past the lead

Moved to `doc/decision/26.995-a-terminator-is-looked-for-past-the-lead.md`.

### 26.996 A derived region decodes natively

Moved to `doc/decision/26.996-a-derived-region-decodes-natively.md`.

### 26.997 IEEE 802.3 Manchester was Thomas's

Moved to `doc/decision/26.997-ieee-802-3-manchester-was-thomas-s.md`.

### 26.998 A builder writes a coded region

Moved to `doc/decision/26.998-a-builder-writes-a-coded-region.md`.

### 26.999 Dot-stuffing grows three for two

Moved to `doc/decision/26.999-dot-stuffing-grows-three-for-two.md`.

### 26.1000 COBS adds two, not one

Moved to `doc/decision/26.1000-cobs-adds-two-not-one.md`.

### 26.1001 A builder writes COBS

Moved to `doc/decision/26.1001-a-builder-writes-cobs.md`.

### 26.1002 Six Rust builders did not compile with warnings denied

Moved to `doc/decision/26.1002-six-rust-builders-did-not-compile-with-warnings-denied.md`.

### 26.1003 A builder writes a 24-bit field

Moved to `doc/decision/26.1003-a-builder-writes-a-24-bit-field.md`.

### 26.1004 A builder pads to where the struct ends

Moved to `doc/decision/26.1004-a-builder-pads-to-where-the-struct-ends.md`.

### 26.1005 A builder writes an 8-bit tag

Moved to `doc/decision/26.1005-a-builder-writes-an-8-bit-tag.md`.

### 26.1006 One size field states two byte runs

Moved to `doc/decision/26.1006-one-size-states-two-byte-runs.md`.

### 26.1007 A builder writes in the marker's order

Moved to `doc/decision/26.1007-a-builder-writes-in-the-markers-order.md`.

### 26.1008 A deadline survives the clock wrap

Moved to `doc/decision/26.1008-a-deadline-survives-the-clock-wrap.md`.

### 26.1009 A reply is matched without ending it

Moved to `doc/decision/26.1009-a-reply-is-matched-without-ending-it.md`.

### 26.1010 An older contract compares by value

Moved to `doc/decision/26.1010-an-older-contract-compares-by-value.md`.

### 26.1011 Verify names only what is unread

Moved to `doc/decision/26.1011-verify-names-only-what-is-unread.md`.

### 26.1012 An arm sized by its argument is written

Moved to `doc/decision/26.1012-an-arm-sized-by-its-argument-is-written.md`.

### 26.1013 An enum array is read element by element

Moved to `doc/decision/26.1013-an-enum-array-is-read-element-by-element.md`.

### 26.1014 A builder writes a trimmed run

Moved to `doc/decision/26.1014-a-builder-writes-a-trimmed-run.md`.

### 26.1015 A builder writes where an offset puts it

Moved to `doc/decision/26.1015-a-builder-writes-where-an-offset-puts-it.md`.

### 26.1016 A span its expression sizes is checked after

Moved to `doc/decision/26.1016-a-span-its-expression-sizes-is-checked-after.md`.

### 26.1017 A run of argued structs is written

Moved to `doc/decision/26.1017-a-run-of-argued-structs-is-written.md`.

### 26.1018 The other three builders take struct arguments

Moved to `doc/decision/26.1018-the-other-three-builders-take-struct-arguments.md`.

### 26.1019 The other three check a span after

Moved to `doc/decision/26.1019-the-other-three-check-a-span-after.md`.

### 26.1020 The other three write an argued arm

Moved to `doc/decision/26.1020-the-other-three-write-an-argued-arm.md`.

### 26.1021 A run with two delimiters writes the first

Moved to `doc/decision/26.1021-a-run-with-two-delimiters-writes-the-first.md`.

### 26.1022 A PUBLISH packet is built

Moved to `doc/decision/26.1022-a-publish-packet-is-built.md`.

### 26.1023 verify checks checksums

Moved to `doc/decision/26.1023-verify-checks-checksums.md`.

### 26.1024 A pad reaches where the next member is

Moved to `doc/decision/26.1024-a-pad-reaches-where-the-next-member-is.md`.

### 26.1025 The other three write where an offset puts it

Moved to `doc/decision/26.1025-the-other-three-write-where-an-offset-puts-it.md`.

### 26.1026 The other three pad to the next member

Moved to `doc/decision/26.1026-the-other-three-pad-to-the-next-member.md`.

### 26.1027 A tag in bits is stored by its reader

Moved to `doc/decision/26.1027-a-tag-in-bits-is-stored-by-its-reader.md`.

### 26.1028 A wide peek is held by the reader

Moved to `doc/decision/26.1028-a-wide-peek-is-held-by-the-reader.md`.

### 26.1029 Packed decimal is written

Moved to `doc/decision/26.1029-packed-decimal-is-written.md`.

### 26.1030 Fixed point is built as its stored integer

Moved to `doc/decision/26.1030-fixed-point-is-built-as-its-stored-integer.md`.

### 26.1031 A dissector checks a checksum

Moved to `doc/decision/26.1031-a-dissector-checks-a-checksum.md`.

### 26.1032 The other three write packed decimal

Moved to `doc/decision/26.1032-the-other-three-write-packed-decimal.md`.

### 26.1033 The other three hold a wide peek

Moved to `doc/decision/26.1033-the-other-three-hold-a-wide-peek.md`.

### 26.1034 verify reads every located member

Moved to `doc/decision/26.1034-verify-reads-every-located-member.md`.

### 26.1035 wire --check pairs members by name

Moved to `doc/decision/26.1035-wire-check-pairs-members-by-name.md`.

### 26.1036 A resend is told its exchange

Moved to `doc/decision/26.1036-a-resend-is-told-its-exchange.md`.

### 26.1037 A wide located offset is computed wide

Moved to `doc/decision/26.1037-a-wide-located-offset-is-computed-wide.md`.

### 26.1038 A vector is one whole message

Moved to `doc/decision/26.1038-a-vector-is-one-whole-message.md`.

### 26.1039 A resend interval beside a total wait

Moved to `doc/decision/26.1039-a-resend-interval-beside-a-total-wait.md`.

### 26.1040 A variant states its size

Moved to `doc/decision/26.1040-a-variant-states-its-size.md`.

Open after it, for the next session: a builder that chooses among arms, or
a variant size written as arithmetic, is declined rather than computed; the
generated checks build no baseline for a struct holding one.

### 26.1041 A located chain is followed through the message

Moved to `doc/decision/26.1041-a-located-chain-is-followed-through-the-message.md`.

### 26.1042 A second resend schedule once part is held

Moved to `doc/decision/26.1042-a-second-resend-schedule-once-part-is-held.md`.

### 26.1043 The walkers place a located struct from the message

Moved to `doc/decision/26.1043-the-walkers-place-a-located-struct-from-the-message.md`.

### 26.1044 A chain ends on a sentinel

Moved to `doc/decision/26.1044-a-chain-ends-on-a-sentinel.md`.

### 26.1045 A when reads where its struct sits

Moved to `doc/decision/26.1045-a-when-reads-where-its-struct-sits.md`.

### 26.1046 An at reads no sealed or coded interior

Moved to `doc/decision/26.1046-an-at-reads-no-sealed-or-coded-interior.md`.

### 26.1047 A format with no maximum states only the limit

Moved to `doc/decision/26.1047-a-format-with-no-maximum-states-only-the-limit.md`.

### 26.1048 A nested checksum is its own struct's

Moved to `doc/decision/26.1048-a-nested-checksum-is-its-structs.md`.

### 26.1049 An opaque region has its size

Moved to `doc/decision/26.1049-an-opaque-region-has-its-size.md`.

### 26.1050 A checksum may cover the message before it

Moved to `doc/decision/26.1050-a-checksum-may-cover-the-message-before-it.md`.

### 26.1051 A parameter's own bound is checked by no backend, again

Moved to `doc/decision/26.1051-a-parameter-s-own-bound-is-checked-by-no-backend-again.md`.

### 26.1052 A sized arm beside a framed one

Moved to `doc/decision/26.1052-a-sized-arm-beside-a-framed-one.md`.

### 26.1053 The differential asks an argued struct to validate

Moved to `doc/decision/26.1053-the-differential-asks-an-argued-struct-to-validate.md`.

### 26.1054 An expired exchange is forgotten

Moved to `doc/decision/26.1054-an-expired-exchange-is-forgotten.md`.

### 26.1055 A driver takes an exchange by id

Moved to `doc/decision/26.1055-a-driver-takes-an-exchange-by-id.md`.

### 26.1056 A struct may name a value its fields assemble

Moved to `doc/decision/26.1056-a-struct-may-name-a-value-its-fields-assemble.md`.

### 26.1057 The differential asks an argued struct everything

Moved to `doc/decision/26.1057-the-differential-asks-an-argued-struct-everything.md`.

### 26.1058 Every reader computes a checksum, and a span refuses what does not fit

Moved to `doc/decision/26.1058-every-reader-computes-a-checksum.md`.

### 26.1059 The walkers read a named value, and six readers compare it

Moved to `doc/decision/26.1059-the-walkers-read-a-named-value.md`.

### 26.1060 The map and the dissector show a named value

Moved to `doc/decision/26.1060-the-map-and-the-dissector-show-a-named-value.md`.

### 26.1063 A fixed struct's frame is the message, and a nested one's itself

Moved to `doc/decision/26.1063-a-fixed-struct-fills-its-frame.md`.

### 26.1064 A driver tracks an exchange by its id alone

Moved to `doc/decision/26.1064-a-driver-tracks-an-exchange-by-id-alone.md`.

### 26.1065 `seekable = blockwise(N)` is a permutation that stays in its block

Moved to `doc/decision/26.1065-blockwise-is-a-local-permutation.md`.

### 26.1066 The walkers sum a pseudo-header they are handed

Moved to `doc/decision/26.1066-the-walkers-sum-a-pseudo-header-they-are-handed.md`.

### 26.1067 The dissector checks no span the frame cut short

Moved to `doc/decision/26.1067-the-dissector-checks-no-span-the-frame-cut.md`.

### 26.1068 std carries xz and zstd, and a flag may choose the compression

Moved to `doc/decision/26.1068-std-carries-xz-and-zstd.md`.

### 26.1069 A sum the walker declines is a failure, and FLAC's frame CRC is summed

Moved to `doc/decision/26.1069-a-sum-the-walker-declines-is-a-failure.md`.

### 26.1070 An authenticated region hides nothing from the walker's listing

Moved to `doc/decision/26.1070-an-authenticated-region-hides-nothing-from-the-walker.md`.

### 26.1071 A tag's covered span refuses a region the frame does not hold

Moved to `doc/decision/26.1071-a-covered-span-refuses-a-region-the-frame-does-not-hold.md`.

### 26.1072 A scaled number keeps its sign, and the walker reads text numbers

Moved to `doc/decision/26.1072-a-scaled-number-keeps-its-sign.md`.

### 26.1073 A negative length is zero in the dissector, and an unreadable arm is unselected

Moved to `doc/decision/26.1073-a-negative-length-is-zero-in-the-dissector.md`.

### 26.1074 A framing guard at a zero cursor is not emitted, nor asked twice

Moved to `doc/decision/26.1074-a-guard-at-a-zero-cursor-is-not-emitted.md`.

### 26.1075 A token set may end where its length says

Moved to `doc/decision/26.1075-a-token-set-may-end-where-its-length-says.md`.

### 26.1077 A text number or a token may run to the frame less a fixed tail

Moved to `doc/decision/26.1077-a-text-number-or-a-token-may-leave-a-tail.md`.

### 26.1078 Both walkers name the same check refusing a text number

Moved to `doc/decision/26.1078-both-walkers-name-the-same-check-refusing-a-text-number.md`.

### 26.1079 A named value may read a text number, compare, and test a token

Moved to `doc/decision/26.1079-a-named-value-may-read-a-text-number.md`.

### 26.1080 A registry declares a keyspace of typed cells

Moved to `doc/decision/26.1080-a-registry-declares-a-keyspace-of-typed-cells.md`.

### 26.1081 A registry is generated in C

Moved to `doc/decision/26.1081-a-registry-is-generated-in-c.md`.

### 26.1082 Both walkers test a token in a named value

Moved to `doc/decision/26.1082-both-walkers-test-a-token-in-a-named-value.md`.

### 26.1083 Both walkers validate a text number whose ceiling is 2^64 - 1

Moved to `doc/decision/26.1083-both-walkers-validate-a-text-number-whose-ceiling-is-2-64-1.md`.

### 26.1084 A registry is walked from its image, in both walkers

Moved to `doc/decision/26.1084-a-registry-is-walked-from-its-image.md`.

### 26.1086 Generated checks size a text number by its digits

Moved to `doc/decision/26.1086-generated-checks-size-a-text-number-by-its-digits.md`.

### 26.1085 A registry written at runtime is read as a packed one

Moved to `doc/decision/26.1085-a-registry-written-at-runtime-is-read-as-a-packed-one.md`.

### 26.1087 A registry is generated in Python

Moved to `doc/decision/26.1087-a-registry-is-generated-in-python.md`.

### 26.1088 A registry is generated in C++, and a u64 text number compiles

Moved to `doc/decision/26.1088-a-registry-is-generated-in-cpp.md`.

### 26.1089 A registry is generated in Rust

Moved to `doc/decision/26.1089-a-registry-is-generated-in-rust.md`.

### 26.1090 A registry's default is a cell of its type

Moved to `doc/decision/26.1090-a-registry-default-is-a-cell-of-its-type.md`.

### 26.1091 An arm that answers what the chain already does is not a branch

Moved to `doc/decision/26.1091-an-arm-that-repeats-the-chain-is-not-a-branch.md`.

### 26.1092 A bound at a zero base is asked as what it is

Moved to `doc/decision/26.1092-a-bound-at-a-zero-base-is-asked-as-what-it-is.md`.

### 26.1093 An enum and a member path collide only where a name does

Moved to `doc/decision/26.1093-an-enum-and-a-member-collide-only-where-a-name-does.md`.

### 26.1094 A bound may name an arm of the member's own enum, bare

Moved to `doc/decision/26.1094-a-bound-may-name-its-own-arm.md`.

### 26.1095 A wire bound written as an enum arm is compared by its value

Moved to `doc/decision/26.1095-a-wire-bound-written-as-an-arm-is-compared-by-value.md`.

### 26.1096 A variant with a length of its own measures itself

Moved to `doc/decision/26.1096-a-sized-variant-measures-itself.md`.

### 26.1097 A discriminant or a length reads through nested structs

Moved to `doc/decision/26.1097-a-selector-reaches-through-nested-structs.md`.

### 26.1098 An `at` through checksummed bytes carries no marker

Moved to `doc/decision/26.1098-an-at-through-checksummed-bytes-carries-no-marker.md`.

### 26.1099 A run may name the bytes it holds

Moved to `doc/decision/26.1099-a-run-may-name-its-bytes.md`.

### 26.1100 A bare `default: opaque` takes any discriminant

Moved to `doc/decision/26.1100-an-opaque-default-takes-any-value.md`.

### 26.1101 The dissector counts a text number in digits

Moved to `doc/decision/26.1101-the-dissector-counts-a-text-number-in-digits.md`.

### 26.1102 A `when` may read a `let` of its struct

Moved to `doc/decision/26.1102-a-when-may-read-a-let.md`.

### 26.1103 Argued structs reach the walker differential

Moved to `doc/decision/26.1103-argued-structs-reach-the-walker-differential.md`.

### 26.1104 The C walker is handed an argued struct's arguments too

Moved to `doc/decision/26.1104-the-c-walker-is-handed-arguments-too.md`.

### 26.1105 An arm's member may name its bytes too

Moved to `doc/decision/26.1105-an-arms-member-may-name-its-bytes.md`.

### 26.1106 A registry's keyspace is part of the wire contract

Moved to `doc/decision/26.1106-a-registry-is-in-the-wire-contract.md`.

### 26.1107 `required` asks `have` no question it has already answered

Moved to `doc/decision/26.1107-required-asks-have-nothing-twice.md`.

### 26.1108 A terminated run's framing asks for the terminator without wrapping

Moved to `doc/decision/26.1108-a-terminator-guard-that-cannot-wrap.md`.

### 26.1112 The dissector computes every named value, in `UInt64`

Moved to `doc/decision/26.1112-the-dissector-computes-every-named-value.md`.

### 26.1110 `[remaining]` in a sized arm ends with the variant, whatever follows it

Moved to `doc/decision/26.1110-remaining-in-a-sized-arm-ends-with-the-variant.md`.

### 26.1111 `verify` checks a tag through nested structs, arms and chain links

Moved to `doc/decision/26.1111-verify-checks-a-tag-wherever-it-is-reached.md`.

### 26.1109 A variant that states its size frames its arm

Moved to `doc/decision/26.1109-a-sized-variant-frames-its-arm.md`.

### 26.1113 One view for every frontend, and the window on a terminal

Moved to `doc/decision/26.1113-one-view-for-every-frontend.md`.

### 26.1114 An enum is a choice, and every cell editor is constrained

Moved to `doc/decision/26.1114-an-enum-is-a-choice.md`.

### 26.1115 A run written at a new length moves what sizes it

Moved to `doc/decision/26.1115-a-run-at-a-new-length.md`.

### 26.1117 A checksum over an image, part by part

Moved to `doc/decision/26.1117-a-checksum-over-an-image.md`.

### 26.1148 An unsigned value past INT64_MAX is large, not negative, in C

The C walker's own fuzz corpora (`make fuzz-walker`, kept for the first
time) replayed through both walkers' verdict, values, widths and offsets
-- the replays before this asked the generated readers' corpora, which
the walker's coverage never guided. bitcoin's `output` over a compact
size of `ff 00000000ffffffff` -- 2^63 and more -- was accepted by the C
walker and refused by `walk.py` and the four backends: `ctx_load` cast
the `u64` to `int64_t`, the value read below zero, and 14.2b's
negative-length clamp made the script empty. The same cast sat in the
`[min]`, `[max]`, `[must_eq]` and `must_be_one` comparisons, so `u64 x
[max = 1000]` holding 2^64 - 1 passed and `[min = 5]` refused it, in a
member's checks and in a variant arm's -- where the four backends,
asked the same five messages, each answer as `walk.py` does. A length
program that is one unsigned field and nothing else now reads past
INT64_MAX as INT64_MAX, and the comparisons read the value by the
member's own signedness. The first version saturated where an expression
LOADS a field, and the gate caught it: inside a larger program the bits
are what count, and `popcount(present)` over bit 63 counted 63
(`test_popcount_counts_a_bitmap.py`). Held in `test_walker_c.py`
(`test_a_length_past_int64_is_past_the_frame_not_negative`,
`test_a_u64_past_int64_is_held_to_its_bounds_as_unsigned`), each failing
on the old walker. Two differences the replay shows are not faults: a
position past 2^29 bytes is no `uint32_t` of bits, which `situ_walk.c`
states and refuses; and a frame shorter than a struct's `size_min_bits`
-- which every generated reader calls `no-view` -- is answered member by
member by both walkers, the Python `acquire` checking the floor only for
a fixed struct, and they differ only past its end. After the fixes, the
same corpora through the four backends' drivers: every schema agrees.
Through the two walkers, what still differs is in one of four classes,
none a fault: a member after one too wide for `uint32_t` bits (cpio,
matroska, png, riff); a member's answer in a message both walkers
refuse (26.1142's class: edges, hpack, quic and most of netlink and
padded); a multi-byte read in `endian native`, which the C walker
declines by design and `walk.py` reads in the host's order (native,
netlink); and a `pad_to` read as a number, which C declines for having no
byte order and `walk.py` reads big-endian -- no frontend reads a pad's
value. A struct with no members gave the verdict driver nothing to
print, a harness artifact.
The six asks the replay had not made -- elements, arms, tags, gates,
markers, region counts -- over 41 of the 62 corpora (the rest claim
runs of billions, which the test's element lister walks one by one)
found no walker fault: what differed was the test helpers, which counted
a `x[remaining]` varint run in bytes and printed a negative count raw
where the walker's public counts count varints and hold at zero, and
read `switch (remaining)`'s selector as a placement, raising on every
NTP message. They ask what the walk asks now; what remains is counts in
messages both walkers refuse.

### 26.1156 A count over a huge unsigned field is past the frame in C, not empty

`make fuzz-walker-c-differ` (26.1152), `edges`: `u16 d[n + 1]` over a
varint `n` past INT64_MAX was accepted by the C walker and refused by the
C reader and `walk.py`. 26.1148 saturated a length program that IS one
unsigned field; `n + 1` is not, and wrapped -- for `n` = 2^64 - 1 to
exactly zero, so no sign test could have caught it. The evaluator now
notes an unsigned field past INT64_MAX loaded, and whether anything since
could make a value smaller; through only `+`, `|`, `<<` and a `*` by no
zero the result is at least that field, and reads as INT64_MAX, past any
frame. Anything else keeps the bits, which is what `popcount(present)`
over bit 63 needs (the first version of 26.1148 broke exactly that). This
replaces 26.1148's bare-field rule, which it covers. Held in
`test_walker_c.py` (`test_a_count_over_a_huge_unsigned_is_past_the_frame`),
failing on the old walker.

### 26.1177 ELF in the corpus, and what it found

The commonest binary file formats -- ELF, ZIP, PE, GPT -- were absent from
the corpus, and they share one shape the network examples lack: a header
naming where its tables are and how many entries each holds. A run of
structs cannot be placed `at` on its own (26.1041); a struct holding it,
placed `at` and handed the count as an argument (0050, 0068), is how the
header's count reaches it, and that form worked when tried against
`/bin/true` and readelf, and on a `zipfile` archive.
`example/elf` carries it, with an executable and an object file `ld` and
`as` wrote as vectors. Two faults surfaced at once:

- **A built run ignored the count its argument states**, in all four
  builders: three program headers written under `count = 2`. A count field
  is written from the elements; an argument is written by nothing, so the
  plan marks the run (`counted_by`) and the builders refuse a mismatch.
  Held in `test_a_counted_argument_is_held_by_the_builder.py`.
- **C++ named a check id with the accessor's keyword escape**:
  `check_class_` for ELF's `class`, where the other three say `class`.

`example/zip` followed, read from its end: the 22-byte end record places
the central directory and states its count. It found a third fault, C's
walk of a run of variable structs counted by an argument declaring no
argument, and a limit the next entry lifts.

### 26.1454 What follows a struct in a sealed region is placed alike

26.1452's open shape: `sealed(...) { t2 i; u8 d[m]; }` with `t2 { u8 n;
t0 r[n]; ... }` did not compile in C, C++ or Rust. `walk_order` gave a
member of the region every member the region seals -- the nested struct's
own among them -- so `d`'s offset summed `i` and then `i`'s interior again,
through `sealed_i_extent` and `sealed_i_r_span`, which no backend emits
under a gate. The byte-run form, `t3 { u8 n; u8 r[n]; }`, was declined in
all four only by accident of that same list, `i.r` having no length; and
the C note blamed "codec `t3`".

Now a member of the region is preceded by the region's own members, and a
struct of no fixed size inside one (`a_struct_behind_the_gate`) ends the
walk: `preceding_parts` stops there, which C++, Rust and Python place by,
and C's offset blocker asks the same predicate, with a note that says
why. A fixed-size struct keeps what follows it placed. The first attempt,
recorded in 26.1452, restricted the walk alone and broke the byte-run form
in three languages; the missing half was that nothing declined a gated
struct. Corpus output of all four backends is byte-identical.

### 26.1453 A check's baseline is sized for the arm zeros select

Also from the drawer, with the sealed region and relation incidental: two
`gen-checks` baselines that `validate` refused before anything was broken,
so the check failed over correct code in all four languages. Where a
struct has no maximum, the buffer was its minimum, which measures a
variant's smallest arm -- and a zero discriminant selects `default`, here a
`t1` of four bytes behind a minimum of six. It is now `checked_extent`: the
maximum where there is one, else the larger of the minimum and what an
all-zero message takes (`instance.zero_bytes`, which now steps a
`pad_to` to its alignment from the struct's start rather than giving up).
And where zero is `default: error` the fixture writes the first case
(`traverse.selected_arm`, 26.1186), but `no_baseline_stands` measured the
error arm it replaced, which holds nothing, so a fifteen-byte arm behind an
eight-byte fixture went unmeasured; it measures the replacement now, and
such a check is declined. The corpus's 8493 C and Python check names are
the same before and after.

Not changed, and the rest of the drawer's yield: a fixed run of elements
that each take the rest of the frame, `t0 x[3]` with `t0 { u8 a; u8
r[remaining]; }`, is a schema no message satisfies -- 26.1420's class,
whose refusal waits on what 1.x promises -- and its generated checks fail
because no baseline exists. And a C suite with a relation links the relate
layer's `.c` beside the struct's.

### 26.1452 C reached a struct inside a sealed region around the gate

Found by drawing a sealed region, and a relation, into the random schemas
(the kinds the drawer had never drawn). `sealed(aead, nonce = nonce) { u8 c;
t1 x[c + 1]; }` stopped situc with an unknown name `c` -- an internal
error, not a diagnostic -- in C, and in every language's `--layer drive`,
which builds C's. Reduced, it was three faults of one shape in C's
emitter: a struct member inside a gated region was emitted as any nested
struct is, from the plain `situ_view_t`. So `situ_sx_sealed_i_view(view,
&out)` handed out the sealed plaintext with no verification token, the
bypass 26.571 closed for scanned members; a run of them counted by a field
beside it read the count where the field is not readable from outside the
region and answered a constant zero; and counted by an expression it named
the region's members by their unqualified names, which the struct's name
table holds as `sealed.c`.

C++ and Rust have declined such a member all along ("not reachable through
the gate"), so C declines it too, with a note; a scalar of the nested
struct at a fixed offset keeps its gated getter, `situ_sx_sealed_i_a_get
(gate)`, which the differential's nested-member comparison (26.761) reads.
Reaching a nested struct through the gate -- a gated sub-view -- would be
new API in every backend, and no schema here or in a consumer has one.

Two more of the family, from the next seeds. C kept a gated getter for a
member of such a struct where the struct has no fixed size, and its offset
summed `_span_from` and `_extent_from` functions of members nobody emits, so
the header did not compile; it is declined where its offset is dynamic and
`inside_a_nested_member` says the region's struct cannot address it, as C++
and Rust decline it -- a `piece`'s `p.len` at a constant offset keeps its
gated getter, which 26.761's comparison reads. And
`gen-checks` broke a reserved bit or a pad inside a sealed region and
asserted `validate` refused the message -- which by 26.564 it never reads
-- so the generated checks failed over correct code in all four languages.
A reserved member `behind_the_gate` (`traverse`, one predicate for the
four) is skipped there with its reason.

A member of the region after a nested struct holding a run of structs
still did not compile in C, C++ or Rust; recorded open here and closed by
26.1454.

Corpus C headers are byte-identical: none had any of these shapes.

### 26.1451 Python renames a member named like an accessor too

The holder extended 26.1448 to Python (2026-12-12): same trailing `_`. The
module is read back by 0062's guard's own test -- a class-scope name bound
twice -- and the responsible member is found as for C++ and Rust, so `struct
record { u8 at; ... }` has `record.at(msg, 0)` and `view.at_`, and
fuzznet's `persist_wire` has `asked_count_`. `py_name` spells the rename;
the five sites that composed a test's name and then escaped it compose
through `py_composed`, which does not. The guard runs after the rename and
refuses only what it cannot mend: a member named like a type or an enum
value, since `py_name` spells those too and the rename would move a class
or change what a reader prints. The refusal is no longer inside the
emission, which the read-back repeats.

Two faults of 26.1448's in Rust, found by sweeping Python's own affixes in
all four languages. A known set was taken as the answer, so a later
generation with other flags read nothing back: `resolve_offsets` under
`--materialize`, after a plain generation had cached an empty set, met the
member again. A known set is now where the reading starts. And Rust's
emission was read back only when C++'s affixes found a candidate, so a
member `x_raw` or `x_len_from` beside a terminated run `x` -- Rust's own
derived names -- never was. Rust and Python are read back always (a line
scan and one parse); only C++'s costlier reading keeps the filter.

Swept: 661 names and shapes in Python, 30 renamed, each through `build
--layer drive`, an import, its generated checks, `gen-fuzz` and `gen-tamper`;
the 30 through the four-way differential, all agree, and 130 shapes of
Rust's and Python's own affixes the same. The five consumer schemas Python
refused -- fuzznet's `group_act_record`, `settings_local` and `time_local`
(a member `at`), `persist_wire` and `provision_record` -- read alike in all
four, so 93 of the 94 do; the last, openmlx4's `crspace`, has no struct a
driver can acquire.

### 26.1450 Every generator spells a member as its accessor does

26.1448 renamed a colliding member's accessors where `bare_name` and
`_ident` spell them, and asking every command over the renamed shapes found
the generators that spell a member some other way. C++'s vector suite read
`validate` through `c_name` -- `view.validate()`, the class's own check --
and expected 7 of `ok`: a wrong answer, not a compile error. C++'s
`converse`, `drive`, `relate` and `reassemble` called member accessors the
same way, and a key's parameters were named so; a member named `type` or
`class` broke all of them, as it would have before. They spell through
`bare_name` now. Rust escaped a member and then appended a suffix in ten
places -- `{_ident(x)}_bits` -- where the emitter composes and then escapes,
so a renamed `x` was `x__bits` at the call and `x_bits` at the definition;
those compose first too (`_composed`), which spells a keyword's `r#type_bits`
as before.

And Rust's own methods that C++'s list does not hold -- `new`, `as_ref`,
`check_which`, `resolve_offsets` -- join the names a member is looked for
under: a member called `new` met the view's constructor, as `validate` met
its check.

Swept: the renamed shapes through `build --layer drive`, `gen-fuzz`,
`gen-tamper` and vector suites in both languages, and 45 keyword-named
members the same way; all compile and their vectors pass.

### 26.1449 A cut element is measured in C and C++ as Rust and Python measure it

26.1447's disagreement, reduced: `entry { preamble u8[8]; peek u32 first;
variant dev switch (first) {...}; kind_entry kind; }` where `kind_entry`'s
own variant has arms of two sizes. Over nine bytes C's and C++'s extent
stopped at its guard -- the lengths below read fixed fields the view does
not hold (26.322) -- and answered the prefix, 8, which fits; Rust and
Python read a byte past the frame as zero and go on, `kind` adding its own
8, and 16 does not. The preamble was never it, and either half alone
agreed, which is why small schemas did not show it.

Guarding each read instead, as the extent's own peeks are (`_peek_guarded`),
would put a test in every offset a hot accessor
computes. So the guard stays, and what it answers changes: short of the
bytes, the view is copied into a buffer covering every fixed field of the
struct, zero past the frame, its limit kept (`situ_view_padded`), and the
extent is measured over that -- every unchecked read lands in the copy and
reads Rust's zero, and every checked one is checked against the same limit.
C reassigns its view and falls through; C++ measures a copy of itself
through `extent_padded_()`. Not where the struct takes an argument, which
the copy would not carry, nor where a length reads a field inside an arm or
nested struct, at that frame's offset, nor past 256 bytes: those answer the
prefix, as before. Below the prefix itself a nested member starts past the
frame, C adds nothing for it and Python measures it; both exceed the bytes
there, so every walk decides alike.

hull's `manifest` reads alike in all four now
(`test_a_cut_element_is_measured_as_rust_measures_it`, under ASan).

### 26.1448 A member named like an accessor of its class is renamed in C++ and Rust

Decision 0062 kept C++'s and Rust's compile-time refusal of a member whose
accessor lands on a name the class already binds: `u8 x_count; T
x[x_count]` emitted two `x_count()`, a member called `validate` met the
backend's own. Three consumer schemas met it -- fuzznet's `persist_wire`
(`asked_count`) and `provision_record` (`proof_count`), hull's `disc`
(`extent`) -- and the holder settled it the other way (2026-12-12): rename
rather than refuse, mangling where that suffices.

The member's accessors take a trailing `_` -- `x_count_()`, `set_x_count_`
-- in the language whose class binds the name, as a keyword's do; the
backend's methods keep theirs, being what every caller and generated test
writes. Which members is read back from the emitted code
(`situc/codegen/mangle.py`) rather than listed: whether `x_count` beside `x`
collides depends on what `x` is (a run of bytes has no count), so a list
would rename members of schemas that compile. Per language: `required`
beside C++'s static `required(data, len, need)` is an overload, and only
Rust renames it. A schema that compiled emits what it did: over 226
schemas (corpus, examples, fuzznet, openmlx4, hull) the C++ and Rust
accessors, `--materialize` and the differential drivers hash as before
but for the three above, which now compile.

Found on the way: Rust composed a derived name before escaping it, 231
sites, so the escape could not tell the run's `x_count` from the member's
-- those use `_composed` now; C++ read a `must_eq` sibling and a `let`
without the escape, and a register's field in its word type.

Swept: each name C++ calls structural and each affix beside five kinds of
sibling (454 shapes), and registers, lets and parameters (70): all compile
in both languages with their edit and build layers, the 29 renamed ones
pass their `gen-checks`, and C, C++ and Rust read them alike
(`test_a_member_named_like_an_accessor_compiles`). Not mended: a register
field named `raw` in C++, whose `raw_` is the word type's own; and Python,
which keeps 0062's refusal (0a).

C keeps every spelling, and its builder's plan -- whose names every
language's builder uses for parameters -- and its owned form spell through
`keyword_safe`, the escape without the rename: through `bare_name` they
asked for the C++ set, and computing it emitted the whole C++ module inside
every language's edit build, which gate g175 measured as cbor's build
costing twice the calls 1.0's did.

### 26.1447 Withdrawn: an extent too short to measure stays its prefix

Over hull's `manifest`, `entry items[] until ")"` in nine bytes counts one
element in C and C++ and none in Rust, Python and both walkers. C's extent,
with the bytes its lengths are read from missing, returns the fixed prefix
(8), which fits nine; returning the struct's least size (55) made the four
agree there, and gate g172 refused it: websocket's `frame frames[remaining]`
over one byte counts the cut frame in all six readers (26.907), and the
least size made C and C++ count none. So the size is not what separates the
two: `entry` opens with a fixed preamble the bytes do not hold, and the
readers that count none seem to refuse an element whose preamble is wrong
while C and C++ measure it. Closed by 26.1449, which found the preamble
was not it.

### 26.1444 `[self_as]` is a byte everywhere

26.1440 made the Python walker read a wide `[self_as]` by its low byte; the
Rust backend declared it a `u8` constant of the whole value -- `pub const
SELF_AS_IMAGE_CRC: u8 = 0xffff;` -- which does not compile, so openmlx4's
`fs2` had no Rust. `traverse.self_as`, which every backend asks, returns the
low byte now: what `situ_span_byte` and both walkers use.

### 26.1446 The differential prints a run's element as the value it is

The drivers `situc`'s differential builds printed a run's first element as a
signed `long long` in C, C++ and Rust, and Python printed its value, so a
`u64` element past 2^63 disagreed -- openmlx4's `u64 guids[size / 2]` on
random bytes. The backends were right; the drivers print unsigned where the
element is, as a varint run's have since 26.954.

### 26.1445 An extent saturates in C and C++

A computed length saturates at `UINT32_MAX` so that it reads as past any
frame (`situ_nonneg_u32`), and C and C++ then added it to a struct's other
terms in 32 bits: `6 + UINT32_MAX` is 5. A nested struct of six fixed bytes
and `u8 d[size * 4]`, whose product passes 2^32, measured five bytes and
fitted in C and C++, where Rust, Python and both walkers, summing wider,
said it did not. openmlx4's `gph_chain` disagreed on random bytes for it.
Every extent sum in both emitters goes through `situ_add_sat_u32` now, a
runtime function added for it (and to `RUNTIME_SYMBOLS`). Found running the
four backends over the consumers' schemas. The generated C and C++ of every
schema with a variable-length struct changes in text.

### 26.1443 A Rust name that comes out `Self` is `Self0`

fuzznet's `node/members_local.situ` has an enum member `self`, and the Rust
backend's PascalCase made it `Self = 150,` -- the keyword `r#` cannot rescue,
so the module did not compile. `_ident` already gave a `self` field `self_`;
a type name gets `Self0` rather than `Self_`, because a type takes suffixes
and `Self_Mut` is refused under `-D warnings` as `Signed_Mut` was (26.1002).
`test_it_compiles` holds an enum member and a struct of that name. Found by
running the four backends over the consumers' schemas, which only C had
built before.

### 26.1442 A run's count is clamped to the frame before it is multiplied

fuzznet's `u32 leaf_len[count]`, its `count` a `u64`, with a count drawn as
8e18: four bytes an element is a length past 2^63, Lua 5.4's integers
wrapped it negative, and `at = math.min(at + len, tvb:len())` took the
negative -- `payload` was shown at offset minus four quintillion, where the
walker read it empty. A run's count is clamped to one more than the frame
holds, since every element is a byte at least: nothing that fits changes,
an overrun still reads as one, and the product stays small. A loop over
elements of no size, which a count of that order would have run forever,
stops there too. Every dissector with a counted run spells its count with
the clamp now; over fuzznet's `message_wire` the comparison agrees on 90
members.

### 26.1441 An `opaque` member has a `ProtoField`

`opaque undescribed [4]` has no scalar, so `_field` declared nothing for it
while the body added its row: `subtree:add(fs2_boot2.fields.undescribed,
...)`, a Lua error on the first packet, and openmlx4's `fs2` and `mfa` could
not be dissected at all. It is declared bytes, as a coded or sealed region's
are. Over random buffers the two now agree with the walker on 116 and 88
members. No corpus schema here has an opaque member, which is why nothing
failed; of the 166 dissectors those two change.

### 26.1440 The Python walker fills a wide `[self_as]` by its low byte

openmlx4's `checksum u8 image_crc[2] covers(message) is mlx_crc16 [self_as =
0xFFFF]` read its own two bytes as `bytes([0xFFFF])` while summing, which
raises, so the Python walker could not walk `fs2_header` at all. Every
backend's `situ_span_byte` takes the fill as a `uint8_t` and the C walker
reads `fill & 0xFF`: each hole byte is the fill's low byte, here 0xFF. The
Python walker does the same. Found with 26.1439, running the dissector
comparison over the consumers' schemas.

### 26.1439 A delimited `decimal u64` packs

`situc pack` died on fuzznet's `node/permit.situ` -- `struct.error: 'q'
format requires ...` -- so neither walker, nor situ-edit, nor anything built
on the image could open it. `decimal u64 id until "="` has the `u64`'s
2**64 - 1 for its ceiling, and of the four places the packer writes a digits
row, only the member's held such a ceiling as its two's complement, as
26.1083 says the walkers read it; the delimited member's packed the raw
number, and the two arms' deferred the struct. `pack.digits_ceiling` is the
one answer now, and the Python walker reads the ceiling unsigned on an
arm and in the listing as it already did on a member (the C walker's
`uint64_t` compare did all three). Found running the dissector comparison
over the consumers' schemas, which no test of this tree packs. Of the 166
images only `permit`'s changes: it exists.

### 26.1438 A conversation key under a struct that moves is declined

The same shape in the conversation key: `_key_read` asked only whether the
key field's own offset was known, and a field of a struct after a run has
one -- from that struct. So `must reply.h.id == query.h.id`, with `h` behind
`u8 r[k]`, keyed every frame on its first two bytes, and replies matched
requests they did not answer. The key is read before the walk, so no
recorded start (26.1436) can serve it; it is declined, as a key at a moving
offset already was, and the relation says so in the script. No dissector of
the 166 changes.

### 26.1437 A run and a switch read a nested field behind a run

26.1436's start, asked by the two readers it did not reach: a run sized by
a field of a struct that follows a run, `u8 d[h.n]`, was declined by 26.916
-- correctly, while the field could only be read as a place in the frame --
and a `switch (h.kind)` with it. Both read from the recorded start now, and
over a schema of that shape every member agrees with the walker, where
everything from `d` on was declined. No schema of the 166 has the shape;
the test holds it by hand and against the walker.

### 26.1436 The dissector reads a measured struct's fields from where it starts

A nested struct after a run has no constant offset, and its fields'
`offset_bits` are from its own start. The dissector read them from the
struct's: zip's `directory at end.cd_offset` took bytes 16 to 19 of the
archive for the offset -- the local file header's CRC, in a real archive --
and showed the central directory there, and `entry_counts`, the rule over the
end record's two counts, was declined. The read of byte 16 predates
26.1434, which only made the body around it sized. The walker reads `end.*`
through `FIELD_AT` (26.1178); the dissector had no counterpart.

The body records where such a struct starts, `local end__start = at`, and
`_base_of` says what a nested field is measured from: the struct's start
where every holder is at a constant offset, the recorded start otherwise,
nothing where none was recorded -- and 26.916's refusal of a field under a
placed struct stands only in that last case. A start is recorded only where
something reads a field of the member: unconditional, it added a local
nobody read to fourteen other dissectors, against Lua's two hundred
(26.518). zip's is the one of the 166 that changes. zip's directory is dissected
at 86 as `central_directory` with its count handed in, both entries shown,
and the rule's expert fires on a changed count.

### 26.1435 The dissector reads pcapng's blocks, their trailer and their rule

pcapng's enhanced packet sizes its options `max(body_length - 20 -
((captured_length + 3) / 4) * 4, 0)`. Decision 0021 keeps `/` out of this
file's text, so the size went to `_lua_expr`, which spelled `/` only where
it could prove both sides unsigned bits -- a sum is not -- and spelled no
call at all. The packet had no extent, so neither did the block's variant,
and every block showed its type and length and nothing else: no body, no
trailing length, and `length_echo`, the rule comparing the two lengths,
declined. 26.37 had noted that no schema had a bare `/`; pcapng is the
first.

`/` is spelled truncating toward zero, as the backends' is, where it cannot
be proved unsigned -- exact below 2^53, and section 10 has refused a divisor
that may be zero -- and `min` and `max` as Lua's. A field a `when` reads is
captured where the body passes it, as a length's driver is, so the rule
reads `trailing_length` behind the body. The interface block from the
vectors shows its trailer and no expert, and with the trailer changed, the
rule's expert. Over pcapng's vectors the dissector compares 6 members with
the walker, where 4. Of the 166 schemas of situ and its consumers three
dissectors change: pcapng's; fuzznet's `spool/sidecar`, whose `present[(leaves
+ 7) / 8]` was shown raw; and fuzznet's `state/setting_record`, whose
`clear_with_value` rule is checked now, agreeing with the walker on its 33
vector members.

### 26.1434 The dissector sizes a run by an expression over `remaining`

gzip's `u8 deflated[max(remaining, 8) - 8]` and zip's `body` were declined as
"sized by `max(remaining, 8) - 8`, which this dissector cannot locate":
`remaining` is no field, and the run's size was read over fields alone. So
the stream was shown raw to the frame's end and the trailer after it --
gzip's `crc32` and `isize` -- not at all. `remaining` is now what the frame
holds from the member's start, as a `while` condition already had it
(`RUN_EXTRA`). Over the committed vectors the dissector agrees with the
walker on 53 of gzip's members, where it compared 41, and on 30 of zip's,
where 28. Of the 166 schemas of situ and its consumers, those two
dissectors change. Found tallying what the corpus's dissectors decline.

### 26.1433 A named value divides and shifts signed where it may be negative

26.1431's fault, in three more operators: a named value divided, took a
remainder and shifted right over unsigned 64-bit bits (26.1059 wrote down
what the backends did), so for `i8 z` = -7, `let i16 q = z / 3;` was 21843,
`z / 2` -4, `z % 2` 1 and `z >> 70` 0, where they are -2, -3, -1 and -1. By the rule of 26.1431 -- signed where an
operand, for `>>` the shifted one, may be negative and none may reach 2^63,
refused where one may be negative and another may reach 2^63 -- these are
signed now: `/` and `%` truncate as C's do, the most negative value divided
by -1 wraps as Rust's `wrapping_div` does, and `>>` keeps the sign, so a
shift of 64 or more is the sign itself, 0 or -1. Chosen from what C and the
walkers' section 10 arithmetic already do (`/` truncates there), not asked.

Built from the unsigned operators every reader has, so no opcode and no
image format change: `s = 0 - (x >> 63)` is the sign mask, `(x ^ s) - s`
the magnitude, the quotient the magnitudes' with `s(a) ^ s(b)` put back,
the remainder with a's sign, and `>>` is `((a ^ s) >> n) ^ s`.
`expr.signed_formula` builds it in each reader's own terms: an AST for the
packer, the backends' and the dissector's spellings through `let_source`.

No schema of situ, fuzznet or openmlx4 divides or shifts a value that may be
negative: the three with `let`s generate what they did. The test of 26.1431
holds six more values by hand in every reader.

### 26.1432 A setter of a `skip` member does not write a skipped byte

26.1430 made the builders refuse a value whose first byte a `skip` member's
reader passes over; the setters wrote it. Set to a tab, sexpr's `text.open`
became a byte the reader skips, so it read the next one as `open` -- and the
next set of `open` landed on the member after it, `(AB` turning into `\t[B`.
The holder chose what each does (2026-12-11): C's and C++'s setters, which
have no error channel, write nothing, as they do where the member does not
fit (26.27); Python's raises `ConstraintError`; Rust's panics, the Rust
form of raising that keeps the signature. A `Result`, as a versioned setter
returns, was the first version, and `test_what_1_0_promised_still_holds`
refused it: seven json setters 1.0 declared returning nothing no longer did,
and what 1.x promises is still the holder's to give (0a). A `peek`
discriminant read past whitespace is such a member too, fuzznet's
`permit.grant.kind` among them. `traverse.skipped_lead` is the one answer
the four setters share; the builders check the byte they wrote.

The generated views of five schemas change: json and sexpr here, fuzznet's
`media/json` and `node/permit`, and hull's `sexpr/readable`. Nothing in
those trees calls one of the setters. `test_a_skip_member_setter_refuses.py`
holds each language to `(AB`, a tab and a `[`.

### 26.1431 A named value's comparison is cast to the order its operands need

The holder asked why a `let`'s comparisons use no explicit cast. They did:
every backend spelled a named value over `uint64_t` (26.1056), the cast that
keeps `+ - *` free of undefined behaviour and alike in four languages, and a
comparison inherited it -- `(uint64_t)(int64_t)x < UINT64_C(0)`, which is 0
for every x. So `i32 x; let u8 neg = x < 0;` was 0 for x = -1 in all four
languages and the dissector, and Kaitai's regf `is_allocated = cell_size_raw
< 0` meant the opposite of what it says.

The order now follows the operands' ranges over the struct's integer fields,
decided once by `expr.comparison_order`: unsigned where neither may be
negative, which leaves every existing comparison as it was; signed where one
may be and neither may reach 2^63, spelled `(int64_t)` in C, `static_cast<
std::int64_t>` in C++, `as i64` in Rust, and the sign bit flipped in Python,
the dissector's `UInt64` and the walkers' programs, which order the bits
signed with the unsigned comparison they have; and refused where one may be
negative and the other may reach 2^63, since no 64-bit order holds both. An
operand naming something that is no integer field stays unsigned. Settled
with the holder's question, superseding 0a's "the holder's to decide"
(run 60).

Both walkers' named-value arithmetic had no comparison at all: the Python
walker raised on every `let` that compares and its listing left it out
without a word, and the C walker answered UNSUPPORTED. Each comparison
`let` since 26.1079 had gone uncompared by the two independent readers.
They compare now, on the bits.

No schema of situ, fuzznet, openmlx4 or hull orders in a `let`: the code
generated for the three that have `let`s, in four languages, the dissector
and the packed image, is byte for byte what it was.
`test_a_named_value_orders_signed.py` holds the six values by hand in every
reader; `test_a_named_value_is_walked.py` holds both walkers to them.

### 26.1430 A builder refuses a value its reader would skip

`u8 open skip` is read past any leading whitespace, and every builder wrote
what it was handed: `open = '\t'` in sexpr's `text`, or in hull's
`readable.situ`, came out as a tab that the reader passes over, taking the next
byte for `open` and the rest for what follows -- a message `validate` accepts
and every reader reads as something else. Where nothing follows to absorb the
shift, `validate` refused it; with a `remaining` run, nothing did. The four
builders refuse a value whose first byte is one the member's reader skips
(`ConstraintError`, `SITU_ERR_CONSTRAINT`, `Error::Constraint`).
Of the 166 schemas of situ, fuzznet, openmlx4 and hull, four builders change,
each by a check after each `skip` member: json and sexpr here, fuzznet's
`media/json` and hull's `sexpr/readable`.

Found by building with Python's builders and reading back what they wrote,
over every schema in this tree and its consumers: 2,818 builds, 2,501
validated and 5,476 fields compared, and this the one fault. A field with
`[escape]` or `coded` reads back as its wire bytes, which 8.6.1 makes the
reader's. Not asked: builders taking a variant's arm, and views taking
arguments, which the harness could not draw. A setter of a `skip` member wrote
the same; 26.1432 has what it does now.

### 26.1429 The dissector reads a signed field wider than four bytes

Wireshark's `uint` reads four bytes, and an unsigned field of five to eight
was read as two (26.939); a signed one was not read at all, so `i64 k; variant
v switch (k)` said its discriminant was one this dissector cannot read and left
the variant and everything after it undissected. The top part is sign-extended
and the low word added, `situ_swide`: exact as a Lua 5.4 integer, and below
2^53 in 5.2. Real tshark reads `i40 k = -3` and takes the `-3` arm. No
generated dissector of the 166 schemas changes. Found asking which shapes the
dissector declines rather than answers wrongly.

### 26.1428 The dissector reads packed decimal as its digits

26.1396 made C++, Rust and Python read a length in packed decimal as the
number its digits state, as C and both walkers did, and the dissector was left
reading the byte: `bcd2 n; u8 d[n]` over 0x12 gave `d` eighteen bytes and every
member after it the wrong place. Every read the dissector uses as a number --
`_read`, a captured length, a version, a `while` condition's -- goes through
`_as_number` now, and `situ_bcd` decodes as the runtimes' `bcd_decode` does. A
row still shows the field's byte in hex, which reads as the digits (26.222).

None of the 166 schemas of situ, fuzznet, openmlx4 and hull changes: `rtc`
holds the corpus's packed decimal, in registers, which are not dissected.
Found from 26.1396's list of readers, which named three and not the fifth.

### 26.1427 The dissector defines the arithmetic it calls

Which dissectors needed the `UInt64` helpers of 26.1112 was decided before
the body was written, by asking `_let_wide` of every `let`. For a `let` over
fields behind a run, or beside a varint, that answer depends on the locals the
body takes those fields into, so it was no before the body and yes in it: the
script called `situ_w64` and never defined it, and declared no `ProtoField`
for the value its row then added. Either is a Lua error on the first packet
of a message `validate` accepts. Found by a random-schema draw.

The helper goes in where the finished script calls one of its names, and every
`let` gets its field: one no row fills costs Wireshark nothing.
`test_a_dissector_computes_every_named_value.py` reads a `u8` product behind a
run, worked by hand. Over the 166 schemas of situ, fuzznet, openmlx4 and hull,
three scripts change: edges and fuzznet's settings registry declare a field for
a text-number value still marked not shown, and openmlx4's `mfa` loses the
helper it carried and never called.

### 26.1426 A named value is held to its width where it is used

26.1056 says two things of a `let`: a later expression naming it "reads as
its definition", and the result "is held to the declared width". The getters
held it; the parser substituted the definition bare. So `let u8 n = a * b;
u8 p[n];` gave `n` as 14 and sized `p` at 270 bytes for a 3 and 90, and `let
u16 m = n / 7` was 38 where `n / 7` is 2 -- in the four languages, both
walkers and the dissector alike, since all read the one parsed expression.
Found by the dissector, whose row for `n` said 14 beside a run that ran on.

The reading taken is the getter's: a use is the value, held. Where the
definition's interval over the integer fields ahead of it fits the width,
the hold gives the definition back, and it is substituted as written; only
a value that can leave its width is masked, and a signed one sign-extended,
`((v & m) ^ s) - s`. A comparison counts as 0 or 1. So no schema that was
right changes: `dump-ast` of all 166 schemas in this tree, fuzznet, openmlx4
and hull is identical before and after. The corpus's two `let`s named later,
edges' `b & 3` and fuzznet's 0-or-1 `value`, both fit. A 64-bit value is the
arithmetic's own width and is not held.

`test_a_named_value_is_read_alike.py` holds the values by hand in Python.

### 26.1425 An arm's run stops with its variant

`variant v[n]` is its arms' frame (26.1040): `remaining` in one ends where the
variant does, whatever follows (26.1110). A struct in an arm was handed that
frame. A run written there was not: `u8 p[remaining]` in a two-byte variant
handed out the members behind it as its own, in the four languages and both
walkers alike, where `validate` had the verdict right. Six readers agreed, and
the test of 26.1109 asks verdicts. Found by reading back what a builder wrote.
`traverse.framing_variant` is asked wherever `remaining` becomes a length.

The C walker also took `u16 p[remaining]` for as many words as there are
bytes, cut to the frame's end, which is 26.649 in the Python one.

MQTT's bodies and the MFA sections are structs, so they were right; the corpus
has one such run, `edges.opaque_arm_section`.

### 26.1424 What a builder writes of its own

Every builder of 90 drawn schemas, handed the same values in C, C++, Rust and
Python, and 3,197 of the values read back from what Python built. The four
agreed on the first fault, and reading back is what would show it:

- `u8 d[n] [size = 6]` was written as many bytes as were given, so the member
  after it stood inside the six, where no reader looks for it. Since 26.1417
  `validate` refuses what came out; before, it could pass. What the run leaves
  is zeros now (`ROOM`), and a longer one is refused. It is the first time such
  a builder works for a run that does not fill its room.
- A varint or a bit field counting structs was written the run's length in
  bytes: C did not compile, and the others built what `validate` refuses unless
  every element is one byte. bitcoin's `transaction` and cbor's `array` were
  among them. They count by the walk a `u8` count has used.
- Python alone: no `_offset` for the member behind a pad the data sizes, which
  26.1415 gave C++ and Rust; `OverflowError` for a number wider than its
  field, where the docstring promises `ConstraintError`; and a struct with a
  member of its own name.

A variant taken by value whose arm is pinned is declined; the arm's own
builder has it.

### 26.1423 A cut element's digits panicked in Rust

`struct i { u16 a; decimal u16 n until ","; u8 d[n]; }` in a run, or twice in a
row: `validate` measures an element the frame cuts ahead of `n`, the scan for
the comma is clamped to the bytes there are, and `n_raw` sliced from where `n`
would start. Six bytes ended the process, in 1.0 as now; every other length
read answers 0 there. It is clamped as the scan is.

Found by comparing readers over a mixed schema. Asked since with `validate`
and `required` alone under `catch_unwind`: 23 kinds of length by 4 of run in
eight holders, and 136 drawn schemas, with the one panic and none after.

### 26.1422 A covered write reads its offset through the reader

Rust's writer has no accessors, and an ordinary setter reads what its offset
asks through `as_ref()`. The setter that marks a nested struct's tag did not,
so behind a run sized by packed decimal its module did not compile. One of the
96 mixed schemas had it; the other 95 compile in four languages.

### 26.1421 Floats in the generated checks

Since 26.1349 an `f32` or `f64` reads as its IEEE 754 value, and `gen-checks`
went on comparing it as an integer: for any schema with a plain float the C and
C++ suites failed over correct code and Rust's did not compile. 1.0's, whose
accessors gave the bits, passed. Nothing in the tree has a plain float field,
which is why nothing said so; 26.1418's drawn schemas do. The checks compare a
float's bits, `traverse.float_bits`, and C's round trip writes finite values,
since a NaN need not keep its bits through a register.

`test_the_generated_checks_hold` ran C and Python and runs all four.

### 26.1420 Generated checks over the mixed schemas

The rest of what `gen-checks` had wrong over 26.1418's schemas, each a fixture
of zeros that is no message: an arm with more bytes than the fixture, chosen by
the smallest value its enum admits; digits behind a member the data sizes; and
a tag covering, or a covered write behind, a struct whose comma zeros never
spell. `no_baseline_stands` is told the fixture's size. The corpus keeps all
16,310 of its checks.

Still failing, and left: schemas no message satisfies. A nested struct that
takes the rest of the frame with a member behind it, `rest r; u8 x;`, is
accepted, and all six readers refuse every message; the same run written in
place, `u8 r[remaining]; u8 x;`, leaves room for what follows (26.894). Whether
to refuse the first is open: it would refuse a schema 1.0 took.

### 26.1419 A region summed to its ends

An image names the first and last member a tag covers, and a walker sums
between them (26.579). It took them from the region's fields, so a region that
begins or ends with reserved bytes, a pad, a byte-order marker or a variant was
summed without those, and a message both peers wrote right was corrupt to both
walkers; a region of reserved bytes alone had no sum. `covered_ends` takes any
kind of member. And one ending in half a byte, `u4 a; u4 b;`, was summed to the
byte before. The four languages were right: the differential was never asked,
the corpus's 41 tags covering no such region.

In C, a region ending in tagged items that name no `end` was summed to where
they begin. The other three had it to the end of the frame.

An image packed before this carries the old members: pack it again.

### 26.1418 Mixed paradigms, drawn at random

Section 1's third property had not been drawn: tagged regions, index tables and
checksums among the members of 26.1413 and 26.1415. 96 valid schemas, in four
languages with their tables and fuzz harnesses. One shape did not compile, and
with it came a wrong answer:

- A checksum of a struct an arm holds was taken in C for the outer struct's
  own. `_covered` named bytes 0 to 0, `_compute` summed none of them and
  answered OK, and `_check` called an offset nobody emits where the place
  moves. It is the inner struct's over the arm's view now, as a plainly nested
  one has been, and that view asks whether the arm is the one selected.

And 26.1415's open item: `variant v[n] switch (n)`, one number both size and
choice. Its builder wrote `n` from the arm's length, which is another case's,
or the case's beside bytes it does not count, and answered OK. The reader
states no extent for the shape, so there is nothing to hold it to, and the
builder is declined with that reason. No known format has it.

### 26.1417 All of a pinned member's room

`[size = N]` is N bytes however few the message fills (26.1380), and nothing
asked whether the frame holds them. At a static offset `SIZE_MIN` does; behind
a member the data sizes, a message ending inside the N bytes was taken by the
four backends and both walkers, and `[remaining]` behind it began past the end,
which `_offset` hid by clamping. `required` had it right.

All six agreed, so no comparison of readers could show it. 26.1416's did: the
offsets table does not clamp, and said 13 of a message 12 long. The check that
the declared length fits the frame asks for N where there is an N, and the
dissector marks such a message malformed.

### 26.1416 Every other command over the drawn schemas

Fifteen invocations over 90 drawn schemas, and their C compiled. Besides
`gen-checks`, which 26.1414 covers, two had faults:

- `--materialize`'s offsets table added the length of a member placed by `at`
  to every offset behind it, in all four languages: such a member stands
  elsewhere. In C it seldom compiled, and answered wrongly where it did. The
  table equals `_offset` for 354 members over 665,551 messages `validate`
  takes; nothing had held it to anything but radiotap. C's did not compile
  for a member called `struct` or `int`, either.
- `gen-fuzz` in C named an `int24_t`, read an `f32` into a `uint32_t`, took
  `vint x[2]` for an array of structs, and asked for the arms 26.1415
  declines; in Rust it read a member placed by `at` without its message.

### 26.1415 More kinds, drawn at random

26.1413 again with `at`, `let`, enums, floats, fixed point, packed decimal,
byte-order markers, signed discriminants, pads the data sizes and the `edit`
layer's copies and builders, in four languages: a third of 120 schemas did not
compile, from five causes.

- A builder fills `reserved u8[align_up(n, 4) - n]` to where the reader puts
  the member behind it, and C++ and Rust give a scalar no `_offset` to ask. The
  member behind such a pad has one now.
- A negative `case` was written `-1u` and `-1 as u64`: no C++ under `-Werror`,
  no Rust, and in C a default builder let the claimed value through.
- `hex u8 n until ";"` was copied as a run of bytes.
- A member behind one nobody can measure, a region whose codec has no length,
  is declined, and its check, its setter, the arms behind it and a `let` over
  it called what it has not. `offset_unresolvable` covers a nested struct and a
  variant with no length, and all of those ask. An arm that pads to where it
  stands is no such variant: framing cannot measure it and placing can, which
  is radiotap.
- `default: opaque` with a member behind it was accepted, where the same arm
  written `u8 r[remaining]` is refused: both walkers read the member out of the
  arm's own bytes and took the message. It is refused now, unless the variant
  states its size. No schema of the corpus or of 1.0 has one.

A size and a discriminant that are one number, `variant v[n] switch (n)`, had
a builder that does not compile where the number is a varint (26.1418).

### 26.1414 What zeros measure

`gen-checks` over the drawn schemas of 26.1413 failed, or did not compile, over
correct code for half of them. One check lays out an instance of a struct with
no worst case and asks each member where it starts, against sizes added up by
`instance.plan`; a nested struct was added as its minimum, where a line whose
newline zeros never spell runs to the end, and `T x[n + 1]` as one element.
`zero_bytes` measures what zeros are, or says they do not say, and
`zeros_overrun` whether anything stands behind a line that never ends, of which
no reader gives a view. And C set a length written in digits through a setter
nobody emits, where the other three had asked.

### 26.1413 Schemas drawn at random

Every sweep so far put one construct inside one other. Structs three to five
deep with members of every kind, drawn at random: 38 of 283 gave C that did
not compile, C++ and Rust failing with them, in 1.0 as now.

- A run whose element takes the rest of the frame, ended by a terminator or a
  condition, was declined (26.907), and the members behind it by some of what
  is emitted for them and not by the rest: a setter and a check called offsets
  nobody wrote. It is walked as a counted one is since 26.1376, so nothing is
  declined: with no element in it, what stands behind it is read, and after
  one the terminator does not come and `validate` refuses.
- A fast check's helper written for a block that was then dropped is dropped
  with it; a method lifted at two depths is two functions, in C++ and Rust a
  redefinition before and in Python a call with the wrong arguments.
- Names: a member `e` has an `e_offset`, which was taken for the fast check's
  own; a `type` behind a member of no fixed size was `e_r#type` in Rust;
  `property` took the decorator below it in Python, and `into` lost to the
  prelude's. A member named for what the class has itself, `extent` or `at`,
  is 0062's.

283 drawn schemas compile in C, and the 97 of them given to the six readers
over short random frames agree on every message `validate` takes, under
AddressSanitizer. Where the frame ends inside a member, readers still differ a
level down (26.1393). Thirty of the draws are kept as a test.

### 26.1412 One source makes one package

Two packages are compared byte by byte to find where a fault came in (holder,
2026-12-10), so a build may not leave its own mark. Built twice, in two
directories, time zones, locales and umasks, `situc` and `libsitu-dev` were the
same and `situ-edit-gui` was not: it had the directory it was built in
compiled in, to find `situ-edit` from a checkout, and an installed window ran
what stood there before what is on `PATH`. It looks upward for the checkout it
is in now. All four packages are the same bytes, and `make deb-check` refuses
one naming the directory it was built in.

Nor could a package be built after a new `VERSION`, which had not moved since
the packaging was written: `debian/files` named the last one's .buildinfo.
`deb-check` holds the packages to one version, in what they ask of each other
and in what each program says: the window had the version as a qmake define, no
object depends on one, and it said the last (claude-guidelines, by running it).
It is in a header now, written when `VERSION` moves.

### 26.1411 An installed situc serves all four languages

The packages had C's runtime and no other: the C++ and Rust an installed
`situc` wrote compiled only beside a checkout, and Python's runtime was in a
directory of `situc`'s own. Found on the way to installing it here, by asking
what a project depending on the package would include; every test had the tree.

`situ.hpp` is beside `situ.h` in `libsitu-dev`, and `share/situc/runtime` has
each language's, laid out as here, so `$(situc --print-std-dir)/runtime` is
them in a checkout and installed alike. A project that keeps a copy takes it
from the `situc` it generates with, which is what keeps the two in step
(fuzznet vendors `situ.h`). No flag was added: the directory mirrors the tree
already, for schemas. UDP is compiled and read in each from an install
alone.

### 26.1410 A schema's cost grows with it

From 26.1405's shape, a list made again for every item of it, with the corpus
too small to show another: each construct doubled, and a level of nesting
added, under every command, counting calls.

- `gen-checks` asked along every path, not of every struct, whether zeros are a
  message: seventeen structs each holding the last were 131071 questions, and
  at thirty it did not come back. `traverse.reached` is each struct once.
- `ends_in_the_frame`, `has_computable_extent`, `frameable` and `may_be_empty`
  cut a cycle by the path they came by, and only the question with no path was
  kept. The path matters only where a struct can lead back to it
  (`_leading_back`), so every answer is kept now. The same over 678 random
  graphs of structs, cycles and all, and the C and Rust they generate.
- Whether a member is inside an arm in a sealed region looked at every
  placement for every variant for every member: C took 92.7 million calls for
  seven levels of two arms and takes 6.6. A struct of forty variants, 15.3
  million and 5.0.
- Rust's and C++'s fast checks tried a pattern per member on every line.

What is left over twice the calls for twice the schema is what is written: an
offset behind n members of no fixed size names all n, and the map has a row for
each path. Every command's output over the corpus is the same to the byte.

### 26.1409 What 1.0 promised is held by a test

Whether a schema written for 1.0 still builds and still reads the same was
asked once by hand, in C. `test/compat/record.py v1.0` takes the release's
tree out of git, builds its 72 schemas with its own compiler and keeps them,
their vectors and wire contracts, the 57000 declarations in four languages and
what its Python answered about each vector: half a megabyte, so the check needs
neither the tag nor fourteen minutes of the old compiler. Today's `situc` is
given those schemas. All of it holds; `CHANGED` in the test is where a promise
changed on purpose is named, with its line in `CHANGELOG.md`.

Those schemas do not move, so what it costs to build them is the compiler's
doing: `test/compat/cost.json` has the calls per schema and language, and half
as many again fails. Calls and not seconds: 26.1405 was put down to a loaded
machine. At 3db2f812 radiotap's C took 362 million where 5.6 is recorded.
Recorded anew with `record.py --cost` when a cost is meant. A release gets a
file of its own, made the day it is tagged.

Not held: messages 1.0 refused or should have, which 26.1374-85 changed on
purpose, and the schemas it had no vectors for beyond their declarations.

### 26.1408 A signature is judged by its arithmetic

Between 1.0 and this, `situc wire --check` called CoAP's contract BREAKING --
"a deployed peer misreads these bytes" -- and HTTP/2's changed, over
parentheses: 26.1368 and 26.1370 group an expression for four host compilers,
and the signature printed that text where `sized-by=` had long kept the
schema's own. It prints the plain form for an argument and a tag's decoding as
well, as 1.0 did, so both files are 1.0's again. And the comparison writes
every expression one way on both sides first, so a consumer whose committed
file has either form is told it is current. A grouping that changes the value
is BREAKING as before.

### 26.1407 What regenerating changes is written down

`CHANGELOG.md` says it, by what a reader of the generated code would notice: a
value read differently, a message judged differently, an accessor that came or
went. A change to what the generated code answers, accepts or offers adds its
line there in the same commit.

The packaged `situc` of 2026-11-25 and the tree 700 commits on both said 1.0,
so nothing on the machine could tell the installed one was old, and hull builds
from a checkout for that reason. Versions are `1.02` and `1.02-001` for a later
build of it that is installed (holder, 2026-12-10), which answers that: apt
sees an upgrade, and a project can ask for a least one. Naming the commit
instead was built first and taken out unpushed, the holder having ruled it out
the same evening: two builds of one source could not be compared. A generated
file names the version whole, as 19 has it: each number stands for a change in
the generator, however small (holder, 2026-12-11). So each one changes the
first line of every file a consumer keeps, 317 of them in six projects by
claude-guidelines' count, and situ tells them when there is one.

### 26.1406 A build asks each question once

After 26.1405 radiotap still took 41 s, `edges` 68 and CBOR 19, all of it work
done over again. 792 builds -- every schema in four languages at three layers --
took 2210 s of CPU and take 677; radiotap 3 to 7, `edges` 10 to 14, CBOR 2. The
2849 files are the same to the byte.

- What follows from a struct alone (its own members, what an expression may
  name) is kept with the struct, `ResolvedStruct.facts`. Nothing writes to a
  resolved struct's entries, which is what makes it safe.
- Whether a C struct has an extent or a `required` is answered by rendering it.
  Round CBOR's cycle that was 38520 renderings for eighteen structs; the answer
  is kept by what is in flight, where a cycle is cut.
- The other three languages' builders read C's header to learn what frames
  itself, and had all of C generated for it, twice (`generate_header`).
- The one-pass emitters looked a method up by reading the module from the top.

An interpreter's start is about half of a small schema's 0.6 s now.

### 26.1405 A struct's names are listed in one pass

`situc build` of `example/radiotap` took 317 s of CPU where it had taken 42.
26.1393 asks of every dotted name whether a read of it goes through the nested
struct, and each answer built a table of all the members; 26.1404 asks for the
whole list to find the one field a selector names, each time it is spelled.
The table is built once per list, and an expression asks only about the names
written in it. 41 s, and the output is the same to the byte.

It was found by two tests that ran out of their 300 s, and was put down to a
loaded machine the first time. The test counts the names looked at instead.

### 26.1404 A switch reads its number as the backends do

Four faults in what chooses an arm, found when `example/http` switched on a
number written in digits (26.1401) and by asking the same of signed ones.

`i64 t; switch (t) { case -1: ... }` never chose that arm in C or C++: the
label was `-1u`, 4294967295, which an `i16` converts to and an `i64` does not.
The narrow ones were right under `-Wsign-compare`, which a consumer building
with `-Wextra -Werror` is refused by. A signed discriminant is compared as an
`int64_t` now, and a negative label is a signed number.

Both walkers read the discriminant strictly: digits that are none were a
refusal and the struct had no extent, where every backend reads zero, as in a
length, and leaves the refusal to `validate`. And the C walker refused a whole
message where a delimited number was followed by the variant it selects: its
check for the delimiter wrote the verdict before it looked, and nothing after
it wrote it again.

Open: over a frame that ends inside an arm's run of wide elements, the Python
walker counts the elements the schema says and C those the frame holds.

### 26.1403 The window's qtty depends on the headers it is compiled with

From claude-guidelines (inbox 20261210T1442Z). qmake looks for an INCLUDEPATH
entry one level too high first, and beside a `~/src/qtty` it finds that
checkout: `libqtty.a`'s objects depended on 14 headers of it and were compiled
with the submodule's, so moving the pin rebuilt nothing that includes them.
`gui.pro` named none outside the tree. The `.pro` is qtty's, which has the
same message, so the Makefile says it after the project is read, `-after`,
and the flags stamp carries a word for it: a tree configured before cleans
once. Touching a vendored header recompiles eleven objects, and a second
`make gui` writes nothing.

### 26.1402 A number whose spelling is open is written in the fewest digits

`hex u32 size until "\r\n"` reads `5`, `05` and `0005`, and a builder declined
it, how many digits to write being stated nowhere. Nor were digits written
that end in two bytes, at either of two delimiters, or with no `max`: so
HTTP's chunks, a netstring and every length on a line of its own could be read
and not sent. `[minimal]` was no way out, being a claim about the format that
HTTP does not make.

They are written shortest now, as a varint with several encodings is, and end
at the first delimiter, as a byte run does since 26.1021. Where no `max` says
how long one may be, its type does. One that leaves its delimiter to the next
member is still refused. `http.client` reads a chunked body the generated code
built.

### 26.1401 A run can end by a number written in digits

HTTP's chunked bodies could not be described. Each piece says its size in hex
on a line of its own and the one that says none is the last, and `while (size
!= 0)` was refused, `size` being "a run of bytes, which has no value". That
rule is 26.113's and is about byte runs; digits are one number, which every
reader parses for a length. A scaled number stays refused, its value being a
pair.

`example/http` has `chunk` and `chunked_body` now, trailer and all. The last
piece carries no line end, so a `variant` on the size leaves it out and the
blank line after it is the trailer's. Held beside `http.client`, whose reader
gives the same bytes for pieces made of digits, CR and LF, and whose writer
sent the vector. Left out: the extensions a size may be followed by.

### 26.1400 Four checks that asked for what is not so

Each was written by `gen-checks` for a correct accessor, and failed or did not
compile. The last element of a run of floats was compared with its bits, the
getter having returned a float since 26.1350; and `situ_check_eq` takes
integers, under which most floats are nought and would have agreed. What
follows `u8 d[] until "\0"` was put three bytes on in a buffer of zeroes, which
ends the run at once. What follows `reserved u8[align_up(n, 4) - n]` was put
where no padding would leave it. And a member of a struct nothing can measure
was asked for a view C does not emit.

Found by building and running the checks of 96 shapes in four languages: the
sweeps before had only generated them.

### 26.1399 A struct's minimum stops at its own version

`[since]` members are absent from an older message, so a struct's minimum
leaves out its own. It looked for them in every placement, those of a struct
it holds among them, and took where THAT one's version 1 ends for its own:
`{ u8 c; inner held; u32 z; }` had a minimum of three bytes for seven, and
`{ u8 c; inner held at c; }` three for one, so that a whole message was
refused. The four backends are given the number and agreed on it.

The struct's own members and its variants' arms are what count now. An arm
with a version, behind variable bytes, may be no bytes where the message is
older, and the minimum says so there as it did at a fixed offset. No struct in
the corpus holds a versioned one.

### 26.1398 A check breaks a byte the message has

`struct p { u8 n; e x[n]; }` with a `[must_eq]` in `e`: `gen-checks` wrote a
check for `p` that failed against a correct `validate`, in all four
languages, and `e x[2]` got the same. A member of an element carries the
offset it has in the element, so the check broke some other byte, and over a
zeroed count there was no element at all. Every other constraint's check had
left elements out; the pin's had not. It does now, `e` having the check over
its own bytes. No check of a schema in the corpus goes: the six members this
reaches, CBOR's, were declined already for other reasons.

Found by running the generated checks over shapes made to have a nested
namesake in front of every field a clause names. None of those was wrong.

### 26.1397 A run can end by a field of each element's header

`chunk { header h; ... } chunk c[] while (h.kind != 0)` was refused: a path
in a run condition had crashed the backends, and 26.497 closed the spelling
that still reached them. They read a nested field anywhere since 26.1393, so
the condition follows a path through structs the element holds whole. A
subscript, a run, an arm or a versioned struct on the way is refused as it
was, each being no one struct there in every element.

C++ keyed the element's fields by the last part of their path. An element
with a `kind` of its own beside a header holding one was asked for the
header's, and the run ended by the wrong byte.

### 26.1396 A length in packed decimal is the number its digits state

`bcd2 t; u8 x[t]` over 0x12: C and both walkers gave `x` twelve bytes, and
C++, Rust and Python the byte's eighteen, since v1.0; an expression over one
in a nested struct did the same. Each of the three had one load for a
getter, which decodes, and another for a count, which did not. A digit under
ten reads the same either way, so messages of small numbers could not tell.

### 26.1395 A nested struct's minimum is held before it is read

`h.n`, a varint of a nested `h`, has been read through `h`'s own `_value`
over the rest of the frame since 26.920, and nothing asked whether the rest
held `h` at all. In generated C and C++ three bytes read a fourth: `struct m
{ u8 c; u8 pre[c]; h held; u8 x[held.t]; }` with a `c` larger than the frame.
Every such read holds the minimum first now, in the four backends and both
walkers, and answers zero below it as a length outside the frame always has.
flac, hpack, matroska, wasm and x509 had the read.

### 26.1394 Python frames a switch over its header's field

`header h; variant body switch (h.kind)` made `required` raise NameError: the
read of a nested field at a fixed place named `self` whatever view the caller
asked for, and `required` is static. Rust was told the same in 26.1131.

### 26.1393 A nested member is read through the struct that places it

`header { u8 n; u8 name[n]; u16 size; } message { header h; u8 body[h.size];
}`, as ordinary a shape as there is, and C's header did not compile, since
v1.0: `size` has no place the parent can write down. Nor did anything else
say so. Rust's read of a text number there called itself, C++ read past the
parent's last member, Python raised. The same held wherever the field drives
a `switch` or places a member `at` it, and two levels down.

26.920 had the answer for a varint and one level: read it by `h`'s own
accessor, over a view from where `h` starts. `read_through_its_struct` says so
now of any member the parent has no place for, at any depth, each further
step by the accessor of the view in hand. A backend's offset expression
answers None for such a member where it had summed the whole parent, and a
member placed `at` one asks `h` whether the frame reaches it: ZIP's
directory, placed by its end record, gained that check in all four.

C's setter for a length that moves later members stays the parent's, since it
bumps the generation. Behind variable bytes it stored at the parent's start,
over another field, and goes through `h`'s view now.

The image names such a field by a program: `OFFSET_IN` and `FIELD_FROM` take
a base from the stack, so any number of structs the message places can stand
on the way, and an arm row's `selects` with its high bit set is a program's
offset and no placement. Neither touches an image that did not need it, so the
format version stands. A walker older than this refuses one.

Open, both over a frame cut inside `h`, which `validate` refuses: a member
`at` a varint of `h` is served from offset zero where the varint is not all
there, and the six differ on whether a field two levels down is there,
for a member `at` it or an argument handed from it.

Found by asking what a parent says of a nested struct behind variable bytes,
then by every kind of length driver in every place, over short frames in six
readers with ASan. The corpus holds no header whose length field follows a
variable member.

### 26.1392 A sealed region is opened from the struct that declares it

`struct outer { u8 c; u8 pre[c]; inner held; }`, where `inner` seals part of
itself: the interior's offsets are measured from `held`, and the message
decides where that is. The parent offered a gate of its own, whose getters
and `_range` used those offsets from the parent's start, so a caller who had
verified the tag was handed other bytes as the plaintext and told to open
others. All four backends did it and agreed; C did it for an interior whose
gate is waived too.

The parent has no such gate now, as it has none for an element of a run
(26.1384): `held`'s own view opens it, and that was right. Where everything
before the nested struct is fixed the parent's gate stays, its offsets being
the parent's. A waived interior keeps the parent's setters, which add
where `held` begins. No schema in the corpus has the shape.

### 26.1391 Three more builders write a run its argument measures

`struct a_data { parameter u16 size; u8 data[size]; }`, DNS's record data,
and a WebAssembly section's body: C's builder has written such a run since
it took arguments, the caller handing the bytes and the struct's argument
saying how many, and C++, Rust and Python declined eleven of the corpus's
structs for it. C++ takes the bytes alone, as C does; Rust's slice and
Python's `bytes` carry a length, which is held to the argument's. The plan
says it as facts, `Part.argued`, where it had said it as C.

### 26.1390 The edit copy holds its fixed arrays

Naming what a copy leaves out (26.1388) showed what it was: over fuzznet's
schemas, every `id`, `key`, `root` and `signature`, thirty-two bytes each
and the point of the record. A run the schema counts is copied now, into an
array of the copy's own -- bytes as bytes and wider elements as values, in
front of a run the message sizes or behind one, zeros where the frame stops
short as a single value there reads. Still named and not copied: a nested
struct, a text number, and an array of an enum, whose getter returns each
language's own type.

### 26.1389 A builder writes a float, and a sign in three bytes

The builders declined a float by name, its value not being its bits, and a
signed integer of three, five, six or seven bytes, so a message with either
was read in four languages and built in none. A float goes through the
runtime's `_to_bits`, alone and in a run, as the views read it; a signed one
is held to its own two ends and its bytes are the low ones of the wider
word. Under a byte-order marker both follow it, and so does a run of words,
which the builders had accepted and written big-endian whatever the marker
said. Still declined, by name: packed decimal in a run, an odd width in
native order, and a run of odd widths.

A run of floats in Python was read by a getter annotated `-> int`.

### 26.1388 The edit copy knows a float, and what it leaves out

The `edit` layer copies a message through the view's getters, and its
fields kept the integer of a float's width after the getters came to return
floats (26.1349, 26.1350). So C and C++ converted, an `f32` of 1.5 copied
out as 1 with no warning asked for, Rust did not compile, and Python's
annotation was wrong. And a nested struct, a fixed array and a text number
were in none of the four copies and nothing said so. Each copy names what it
does not hold.

### 26.1387 An owned value is the view's

`build --owned` has loads of its own, which had been taught the marker
(26.660) and packed decimal and not what the view learned since. A float was
converted as a number, 1.5 to 1069547520, and an encode converted it back, so
the round trip that is this mode's promise held while both ends were wrong.
An `i24` had no sign, packed decimal in an array stayed nibbles, a `u24`
array did not compile, and of `pair p[3]` the first was decoded and the
other two were nowhere in the struct. One read and one write serve a member
and an element alike now. A member placed by `at`, or behind a length of its
own, is refused by name; both stopped the generator on an assertion, which
is how the rest was found: every command over every shape of 26.1376.

### 26.1386 Default arms, versioned members and coded bytes are listed

26.1373 asked the corpus what the four backends answer and no walker does.
Asked of `edges.situ`, the schema that exists to be compared, the answer
was 23: every default arm, every `[since]` scalar and the bytes of every
`coded` region. The walker lists them now, and they agree. Six are left,
each named with its reason in the test that counts them.

### 26.1385 A placed member is the message's

`at` counts from the message's start and the member's bytes run to its end
(9.8), in whatever struct it is declared:

- both walkers bounded a placed SCALAR by the struct naming it, so one a
  level down was refused in a message that held it. The structs and runs
  beside it have had `frame_end` and `root` since 26.1043;
- `validate` read one only where it was a plain integer of a word's width
  in a stated order (26.971), so a `[max]` on a `u24`, a packed decimal or a
  member under a byte-order marker was in the schema and the map and asked
  by neither C, C++, Rust nor Python. `located_raw` takes any whole number
  of bytes in any order, and a decimal's digits are held to nine;
- a position before the message was a slice from its far end in Python.

Still the walkers' alone: a text number placed by `at`, whose digits no
backend parses there.

### 26.1384 A record under a codec is an element

A region's length has been its interior's through the codec's expansion
since 26.35, and placed the member behind it; the struct HOLDING the region
was still unmeasurable, "the codec's expansion, not a length". So a
datagram of DTLS records, each sealed on its own, could be declared and not
walked, and no stream of them framed. `resolve` records which regions
`region_extent` can measure, the codec being out of reach where the
question is asked, and `has_computable_extent` reads it. Not where the
expansion has no closed form, nor where a length is inside, in the codec's
output; a region that runs to the frame's end makes its struct do so.
`example/dtls` has the datagram. `required` reads such a length once the
fields behind it are in, as 26.946 has it of a run: a record's ends at byte
13 and its body begins at 21.

What it uncovered, all there before it:

- C could not compile a struct holding one with an UNNAMED sealed region:
  the gate was declared `held_sealed` and asked for as `sealed`;
- C++, Rust and Python gave a run's parent a gate of its own for its
  elements' region, opening element zero under the run's name. C's answer
  stands: the element type has the gate;
- a region running past the frame with no member behind it was clean to both
  walkers and BOUNDS in the four (26.776).

### 26.1383 An opaque arm may hold nothing

`default: opaque;` takes whatever follows a discriminant no case names, and
the variant's minimum was counted over the named arms alone. A message
whose discriminant is unknown and which ends at it, two bytes where the
smallest known body is two more, was shorter than `SIZE_MIN`, so no reader
would give a view of it. The arm's minimum is none, and every arm's getter
already holds its own bytes to the frame.

### 26.1382 A run nobody can step over

A struct with an arm like that one, or a `coded` region, has no length of
its own, so no run of them can be walked. C++ said so and the other three
placed the member behind one by a span none had written, which compiled
nowhere; C counted `[remaining]` of them as a constant zero. All decline
what is behind the run, and C the count. `validate` cannot look at such
elements, and said nothing at all: it holds what the count declares to the
element's minimum now, so two elements over an empty frame are refused. It
still takes a run whose elements are wrong inside; the walkers see those.

### 26.1381 A nested index table is not a frame

`frameable` declines a struct with an `indexed` region, whose table is a
lower bound on what it reaches (26.35), and did not ask that of one nested
in another. So the outer struct was framed at the inner one's table and a
stream's message called whole before the cells had come. It asks a plain
nested struct now as it asks an arm (26.930). And 26.1377 as first written
asked a struct holding a counted run of ITSELF, and answered no: the cycle
is framed if the rest of it is.

### 26.1380 Lengths and entries past their place

From the same sweep:

- `[size = N]` is all of a member's room however much the message fills
  (0039). A longer length is refused by the four and was taken by both
  walkers, which clamp; and behind a member the data sizes, both placed
  what follows a shorter one inside the N bytes. `within_pin` and
  `span_bits`, in the walk, in an arm and at the end of a checksum's span;
- an index entry pointing past the frame was BOUNDS where its element had a
  constraint to check and clean where it had none, in the four, the
  element's checks being what looked. Every entry is looked at.

### 26.1379 Packed decimal runs

Every kind of member inside every parent (26.1376's sweep, the other way
round) found `bcd4 x[n]` read four ways. C decoded each; the other three
handed back the nibbles, `indexed_elements` holding a BCD field out as "one
value written as nibbles", which a `bcd4` is and a run of them is not. All
decode. And `validate` held a counted run to its FIRST element, reading it
past the message when the run was empty, and a fixed run to nothing; every
nibble of every element now, in the six readers. Behind a member the data
sizes, a plain `bcd2` stopped the compiler with an assertion.

### 26.1378 Wide integers away from a fixed place

The integers with no machine word -- `u24`, `i24`, `i40`, `i48`, `i56` --
go through the bit reader, whose offset was the placement's own:

- behind a member the data sizes there is none, and C and C++ wrote `None`
  into the header, which did not compile;
- in a run C added it to an address that already held it, so `u24 a[n]`
  read every element as far past its place as the run is into the struct,
  and `validate` read past the message;
- C++ never extended the sign: an `i24` holding -2 read 16777214, wherever
  it was. C the same under a byte-order marker, which C++ ignored for these.

The corpus has them unsigned, alone, at fixed places. Found by the shapes
and by three values worked out by hand: the random frames were shorter
than the struct that showed the marker's.

### 26.1377 A counted run is framed by its element

`traverse.frameable` asked a `while` run's element whether a prefix can
frame it and not a counted run's, which all four emitters ask. So for
`inner held[c]`, its element taking the rest of the frame in one arm, the
frame layer wrote a reader calling a `required` the same build declines to
define: it compiled in no language.

### 26.1376 Every ending in every parent

26.1374 was one shape, so every way a struct can end was put inside every
thing that can hold one -- 23 endings, 11 parents, random frames of up to
fourteen bytes, the four backends, the walkers and AddressSanitizer:

- a counted run of structs that end in their frame: C, Rust and Python walk
  one and C++ declined it, then named the span it had not written, so the
  header did not compile. And no `validate` held the count to the frame:
  two elements declared over one byte were accepted by all four. C alone
  counted the same run to `[remaining]`. All walk it and check it now,
  `traverse.steps_over` deciding in one place (26.907 as amended);
- a struct placed by `at`: C++, Rust and Python measured it by `required`,
  which refuses a run cut short, and C and the walkers by its extent, as a
  nested member is. All take the extent, and `validate` judges the rest;
- a last run of records the frame cuts: the four take the view for the
  struct's length, so `validate` meets the cut record (26.907). Both
  walkers narrowed to what the run reached and accepted it, though the
  image has carried the flag for it since then, and so did Python's
  one-pass check. C's did for a run of varints and a TLV region.

The sweep is kept as a test over six of the endings and all of the parents
but a fixed offset, in one schema.

### 26.1375 An argument is in no frame

The Python walker read a variant's discriminant as zero where the frame
does not reach it, the backends' rule, and asked it of a `parameter` too,
which occupies no bytes. Over a frame shorter than the argument is wide it
measured the wrong arm: HTTP/2's padded headers, cut after the pad length,
held a whole header block. The C walker and the four backends had it right.

It was the one disagreement over every prefix of every vector in the
corpus, a sweep 26.1374 asked for: no vector leaves a nested member short,
so nothing had.

The two corpus sweeps drew their bytes and read no vector, so neither ever
reached a real message's later members, nor one the frame ends inside.
They read the shortest vectors now, whole and cut, and the walker's fails
without this fix. It does not see 26.1374, whose shape no corpus schema
has; that one is held by its own test.

### 26.1374 A tail excuses nothing before it

`u8 d[remaining]` makes a struct as long as its view (26.907), and all four
backends said so whatever the view held. `struct s { u8 n; u8 pre[n]; rest
r; }` with one byte left for a three-byte `rest` handed it back as whole,
and C's `u16` getter read past the message, under AddressSanitizer, before
anything was validated: the sub-view is the check every fixed getter
trusts. A count running over the frame in front of such a tail was accepted
too, where the same struct without the tail was refused. The extent is now
the view or what stands before the tail, whichever is more, so a cut
element is as visible as 26.907 wanted it and a short view is refused.
Only the struct's own minimum where it recurses, pads or names a version.

Both walkers refused all along, and nothing said so: no vector leaves a
nested tail short. It came out of asking the four for a STRUCT placed by
`at`, which the differential never had, though both walkers answered it.
The first shape tried did not build: C++, Rust and Python measured it by
its `required`, which a struct ending in its frame does not have. They
measure its extent, as C does.

### 26.1373 The walkers answer what the backends do

The corpus sweep compares the lines both sides print, so a member one side
never answers is compared by nobody, silently. Asked which those were,
over vectors and random messages: seventeen members of twelve schemas,
RTP's, WebSocket's and IPv6's payloads among them, answered by four
backends and no walker. Three causes:

- the listing guessed which members the walk could not place, "the next
  things for the walk to learn". It had learned them all, and refuses for
  itself where it cannot; the guess is gone, and nothing it hid disagreed;
- a run in a marker's order was skipped, as 26.974 found scalars were;
- a byte run in a `sealed` region was not rendered, "and nothing has
  decided it should be" -- the aims do, a walker being the backends'
  witness. And a member of such a region whose offset the message decides
  had no place in either walker: it is none of the struct's own members, so
  the sum never met it. Both start it at its region now.

A `[secret]` member stays out of the listing: a gated run is shown only
where the image's capabilities call it `Public`, which an image packed
without `--metadata` cannot. What remains one-sided is CoAP's option
numbers, and getters the backends answer zero from past a short frame.

### 26.1372 The scalar probe asks the type table

The probe picked its members from a written list of names, and what the
list forgot was compared by nothing: BCD (26.222), floats (26.1352), fixed
point (26.1358), enums (26.1371). Its `u{n}` began at two and it held
neither `bool` nor `byte`, so 78 one-bit flags of the corpus, every one
spelled `u1` or `bool`, were read by four backends nobody compared. The
walker printed them all along, which is how the list of keys one side
never prints showed it. `_one_integer` asks `lookup` instead. The corpus
agrees on all of them.

### 26.1371 The differential compares enum-typed members

26.1352's question asked of the rest of the scalar probe's exclusions: an
enum is a different type in each language -- `situ_k_t`, an `enum class`,
`Option<K>`, an `IntEnum` or an `int` -- so the drivers printed none, and
not one of the corpus's enum-typed members, 44 outside arms in 24
schemas, was held to one answer across the four. Each language can give
the number (Rust through `<name>_bits()`), and both walkers already
printed it, their image holding no enums. A member prints it now, and an
enum in a variant's arm prints as any arm's value does.

The four agree over every schema of `example/` and `std/` that builds a
driver, on committed vectors, single-byte mutations of them and random
messages. What the sweep did find was 26.1367's first version.

### 26.1370 A TLV's `tag_decode` is parenthesised like its `tag_running`

The last of the sources `layout` printed minimally for the compilers: a
`tag_decode` part, beside a `tag_running` already printed explicitly.
`(tag + 0) >> 3` came out as `tag + 0 >> 3`, which `-Wparentheses`
refuses. The remaining minimal prints are a name (a discriminant), a
constant (an arm's value), a path (a sealed region's `nonce` and `key`)
and a diagnostic's text. `example/coap`'s wire signature shows its
escape's grouping, `((tag >> 4) / 15) + ...`, regenerated with it.

### 26.1369 A variant's size and an `at` offset are parenthesised too

26.1368's shape, asked of the other sources `layout` prints for the
compilers: a variant's stated size and a located member's offset were
printed minimally as well, and `variant v[(a + b) | 4]` and
`u8 x at (a + b) | 4` failed C's and C++'s `-Wparentheses` the same way.
Both print explicitly; no corpus wire or map file changed, and the four
backends agree on both.

### 26.1368 An argument's expression is parenthesised for every compiler

`expr_to_source` parenthesises every operator for a size, because each
backend hands the text to a compiler with its own precedence table. An
argument's was printed minimally, so `inner(v = (a + b) | 4)` -- or a
`let` holding that, handed as an argument -- became `a + b | 4`, which
C's and C++'s `-Wparentheses` refuse. Arguments print explicitly now.
`example/http2`'s wire signature shows `(length-1)-pad_length` where it
showed `length-1-pad_length`; the same expression, regenerated with it.
openmlx4's and fuzznet's committed wire files are unchanged.

### 26.1367 A comparison is 0 or 1 in a Rust size

situ accepts `u8 d[(a > 3) * b]`, and C, C++, Python and a Rust `let` read
the comparison as the number it is. Rust renders a size from the
expression's text, where `a > 3` stayed a `bool` and `bool * i64` did not
compile (26.1366's finding). A size's source has every operator
parenthesised, so a group whose top operator is a comparison -- a shift is
not one -- is the comparison and nothing else; in the size context
(`cast = "i64"`, bounded or read for `required`) it becomes
`((...) as i64)`. Conditions keep their `bool`s, being rendered under
another cast, and so do the operands of `&&` and `||`.

It is marked in situ's source, before the names in it become Rust. The
first version cast groups in the rendered text, where a call's arguments
may hold `if x == 1 { .. }`, and `example/gzip` stopped compiling; the
corpus sweep for 26.1371 found it. Old and new Rust over the corpus now
differ in 26.1368's parentheses and nothing else. The four backends agree over a member size, a whole-size
comparison, a sized variant and shifts beside them.

### 26.1366 `import-ksy` spells Kaitai's `?:` as arithmetic in a value

situ has no conditional operator; a comparison is 0 or 1 in a `let`, so
`c ? x : y` is `c * (x) + (1 - c) * (y)` where `c` is a comparison and
`(c != 0) * (x) + (c == 0) * (y)` where it is a number. Both branches are
computed, which situ's total arithmetic makes safe. A sign test (`x < 0`)
stays a loss: a `let` compares modulo 2^64, the open question in 0a. Over
the gallery the losses fall 2103 to 2091, 192 of 194 still build, and the
eight imports holding one compile in C, C++ and Rust.

Only in a `let`, because of a fault found on the way and open:
**a comparison used as a number outside a `let` does not compile in Rust
or under C's warnings.** `u8 d[(a > 3) * b]` is accepted by situ and by
C, C++ and Python, and Rust renders a size, a bound, an argument and a
discriminant from the expression's text, where `a > 3` stays a `bool` and
`bool * i64` is refused; C re-prints such an expression with C's minimal
parentheses, and `-Wparentheses` refuses `x + 196608 | y`. A `let` is
spelled from its tree and compiles. So the importer refuses a spelled
conditional in a size or a bound and any non-`let` reader of a `let`
holding one, each a reported loss. 26.1367 makes the Rust half work and
26.1368 the C half; the importer's refusal stays, being cheaper than
proving each use safe.

### 26.1365 Six readers agree on mach-o's recursion through `at`

Mach-o's code signature is a blob whose arm holds requirements, a run of
eight-byte indexes each placing another blob by its offset. Compiled at
last (26.1361), the shape had three readers wrong, each a fault of its
own:

- C required the run at a byte an element: a run inside a recursion cycle
  carries no element width -- the element's layout is not final when the
  run is placed -- and C assumed one where the others read the element's
  own size;
- Rust answered `Bounds` where the others said the depth was exceeded:
  an arm's requirements read their located blobs against the arm's own
  bytes, 26.1362 having carried the message into a run's elements only.
  An arm whose struct reaches a located member now takes it too;
- Python's nesting probe stepped a fixed element by an `_extent_at` it
  does not emit -- 26.1361's fault in a third backend -- and raised on a
  run of two elements.

The test holds the four backends and both walkers to one answer over five
messages, and fails with any one of the three fixes reverted.

### 26.1364 Rust emits no setter for a member placed by `at`

A located member is the message's, at an offset from its start, and a
view holds only its own bytes: C, C++ and Python emit no setter for one.
Rust emitted `set_v` as for any member at a dynamic offset, and stored at
the member's nominal place in the frame -- `u8 v at off` wrote the
element's byte 1, whatever sat there. It says why there is none now, as
its other absent setters do. Found reading the Rust beside 26.1362.

### 26.1363 Python's pinned-literal refusal spells a byte as written

The refusal quotes the literal through `pinned_shown`, which writes a byte
as the four characters `\x04` -- and the f-string the emitter wrote it
into read those back as an escape, so the message carried the byte
itself. Kaitai's ICC profile pins its major version to 4, nine of twelve
real profiles here are version 2, and each said `must_eq ''` with a
control character between the quotes; any pinned zero byte read the same.
The backslash is doubled beside the braces 26.1328 doubles, and the
message shows the literal as the schema spells it.

### 26.1362 Rust reads a run element's located member from the message

A member placed by `at` sits at an offset from the start of the message,
which a Rust view does not hold: a struct whose checks reach one takes it
as `validate_in(msg)` (26.967), and handed it to a single nested member
only -- "a run's elements ... validate through their own paths, which do
not carry it". So `idx items[n]` with `u8 v at off [max = 5]` in `idx`
read `v` against the element's own two bytes, and a value over the bound
was a bounds error in Rust and the constraint in C, C++ and Python. A run
of such elements now makes its struct take the message, and each
element is validated with it.

The shape that found it -- 26.1361's mach-o reduction, a recursion
through a located member in a run element -- had two more readers wrong,
settled in 26.1365.

### 26.1361 A run of fixed elements recursing through `at` compiles in C++ and Rust

The nesting probe walks a run's elements and steps by each one's
`extent()`, which a fixed-size struct does not emit -- its size is a
constant, `size_bytes` in C++ and `SIZE` in Rust. An element that recurses
only through a member placed by `at` is still fixed: mach-o's
code-signature blob index is eight bytes and a blob at its offset, and
neither backend compiled mach_o or mach_o_fat. The step reads the
constant for a fixed element. Compiled, the shape showed two readers
disagreeing about it, 26.1362 and an open item below.

### 26.1360 C's `check` hands a located struct's `_view` its arguments

A struct placed by `at` is reached through `_view(msg, view, &out, ...)`,
whose arguments are those its offset and length read (0050). `check`
called it with the view alone (26.967's fix gave it the message and no
more), so `r x at off * k` with `k` a parameter did not compile in C:
ext2's inode tables sit at a block number times the block size, and the
placed runs of 26.1344 made that import reach it. The offset and length
texts are one method now, which the accessor's signature and `check`'s
call both read. It predates this run; found compiling every gallery
import in all three compiled languages.

### 26.1359 `import-ksy` reads JPEG: members under one condition, grouped

JPEG's segment reads `length` and then `data` sized `length - 2`, both
under `marker != soi and marker != eoi`, then the entropy-coded data to
the end under `marker == sos`. Every part of that was a loss, so the
import kept nothing of JPEG's root and no real JPEG validated. Three
changes, each a shape other formats have too:

- a condition comparing one field with several constants is several
  cases: `!=` joined by `and` holding nothing, the default holding the
  member;
- consecutive members under one `if` are one member of a type holding
  them -- an arm's field is not one integer in the frame, so `data` could
  not be sized by `length` in another arm. What the members read of their
  siblings becomes `_parent.x`, what the rest reads of them `group.x`; a
  member whose expressions this cannot rewrite with certainty (a string,
  `_io`, a `_parent`) leaves the run ungrouped;
- a run to the end under a condition is kept where it is the struct's last
  member, nothing after it being left to say is absent.

And a count read through a member struct (`header.num_skins`, an `s4`) is
held at zero like a size, which quake_mdl met once grouping let its import
reach it. Over the gallery the losses fall 2107 to 2103 and 192 of 194
still build; two imports read one member less than before (openpgp's
`len`, creative_voice's `body_size`), the cut moving by one member, while
JPEG and quake_mdl gain theirs. Twelve real JPEGs validate, their segments
match a plain marker walk, and the six readers agree on all twelve.

### 26.1358 The differential compares fixed point and `f16`

The float fault's shape (26.1352) asked of the rest: which value kinds do
the drivers print? `_SCALAR_TYPES` is a list of names, and fixed point's
`q8_8` family cannot be listed, so no fixed-point member and no `f16` was
compared. Both are their raw integer in all four backends and both
walkers -- measured, and they agree -- so the scalar probe asks them by
kind. Nothing disagreed; the corpus and the gallery hold neither, so this
is coverage for the next schema that does.

### 26.1357 `import-ksy` escapes a member named like a sibling's accessor

Kaitai names a count after its run -- `attributes_count` beside
`attributes`, java_class's every table -- and that is what C++, Rust and
Python call the run's count accessor: C++ and Rust emit two methods and
refuse at compile time (26.569 keeps it so), Python refuses outright
(0062). A member whose name is a sibling's name and one of the accessor
affixes takes a trailing `_`, as one colliding with a C accessor already
does (26.1332), and every reference with it. 16 gallery imports carry
one. Real `.class` files then read alike in all six readers.

### 26.1356 The C walker's driver answers for a struct with no members

`test_walker_c`'s driver asks `VERDICT` and `WHY` -- questions about the
whole struct -- from inside its loop over the struct's members, so a
struct with none printed nothing where the Python walk says `0`. An
import of Kaitai's JPEG keeps nothing of its root (`struct jpeg { }`, the
rest a loss), and the real-file differential met an empty answer rather
than a disagreement. Those two asks run the loop once at least; a
per-member ask keeps the plain loop.

### 26.1355 A sized variant's stated size is required unclamped in C and Rust

`required` reads lengths with the leaf unbounded (26.651): a need the
message states, however large, rather than one clamped to 2^31 - 1 that a
caller can meet and then be handed a frame cut short. C and Rust read a
sized variant's size through `_variant_length`, which always bounded it,
so `variant v[n]` with `n` a 3.5-gigabyte BMP header length required
2147483647 where C++ and Python said 3587591490. 26.1346 sent such
variants down this path; before it they were wrong another way. The
bound follows `leaf_bounded` now. Found by the six-reader differential
over real BMP files, where `bitmap_info` read from the file's first byte
states "BM" and the file size.

Its first form broke Rust for some thirty gallery imports: read
unbounded, a field arrives as `(x as i64)`, and `nonneg((x as i64))` is
`unused_parens` under `-D warnings`. `fourway` compiles Rust without
that flag, so the four-way test passed; the compile sweep over the
gallery found it. The size is unwrapped, and the test compiles the plain
field form under `-D warnings`.

And in C, unbounded meant unwidened: a `u64` size -- MQTT's varint
remaining length -- reached `situ_nonneg_u32`, which takes `int64_t`, as
a raw `uint64_t`, and `test-c`'s `-Wsign-conversion` refused the corpus.
`_over_fields` gained the widened reading a count's leaf already had
(`situ_saturate_i64` for an unsigned leaf, a cast for a signed one), and
the size reads that way in `required`; a test compiles a `u64` size under
the gate's flags.

### 26.1353 `import-ksy` spells an undeclared enum's label as its number

An enum is declared once per width a member reads it at, so one that only
a parameter uses -- android_super's `table_kind`, handed as
`table_descriptor(table_kind::partitions)` -- was never declared and its
label named nothing: "not in scope". Such a label is its number. And
Kaitai's `size: 0` with a `valid` -- java_class's version guard, nix_nar's
-- became `u8 x[0]`, which situ refuses as a run; it moves no byte, so it
goes, its check reported lost. With 26.1351 and 26.1354, 192 of the
gallery's 194 imports build in C (was 186): shapefile_index,
python_pickle, android_super, java_class, nix_nar and compressed_resource
join. ubifs and gguf meet the deliberate refusal of a bound over a `u64`
(`invariant.py`: the check widens to signed 64-bit), which is the parked
let-signedness question's territory rather than an importer fault --
`import-ksy`'s own check builds Python, which is why it passes them.

### 26.1354 A builtin over a pinned field is the constant its interval says

Section 7: an expression whose interval is a single point is a
compile-time constant even if it names a field. `_call_interval` saw that
every argument of `max`, `min`, `align_up` or `popcount` was a point and
then evaluated the call again with `evaluate`, which reads no field -- so
`max(c.n - size(c), 0)` beside `u8 n [must_eq = 6]` was refused as "field
references are not compile-time constants" while `c.n - size(c)` folded.
The builtin is applied to the points in hand. Kaitai's compressed_resource
sizes its type-specific part exactly so, and imports now; the four agree
on the folded size, and refuse a message breaking the pin.

### 26.1352 The differential compares a float

No driver printed an `f32` or `f64` -- `_SCALAR_TYPES` lists integers --
so C and C++ reading 1.5 as 4.6e18 (26.1349) sat beside Rust and Python's
bit patterns with nothing comparing the four. Each driver prints a float
as its bit pattern read unsigned: exact, where a printed value would be
a rounding each language chooses, and the form both walkers already
print, their image holding no float and reading one as the unsigned
integer of its width -- so the walkers are witnesses for floats too. With
26.1349's C change undone, the new test fails at C.

### 26.1351 `[endian]` on a float states its byte order

The check that `[endian]` sits on a scalar of more than one byte read
widths off `u` and `i` names only, so `f64 min [endian = big]` was refused
as if a float had no byte order. Kaitai's `f8be` in a little-endian file
is exactly that -- shapefile's bounding box, pickle's BINFLOAT -- and both
imports failed to compile. Widths are read off `f` names too. The same
reading let `[bit_order]` through on a float, which nothing reads; it is
refused as on any whole-byte scalar, and so are the two other checks
that ask a declared width (a check field's, a nonce's) now able to see a
float's.

### 26.1350 A float is its IEEE 754 value in all four languages

Status:  settled 2026-12-08
Decides: float-accessor-value

Rust returned an `f64` field as `u64` and Python as `int`, the bit pattern,
while C and C++ return `double` (26.1349): one field, two different things
by the language it was read from. 8.1 names the type -- IEEE 754 -- and no
consumer reads a float (openmlx4 and fuzznet have none, the corpus one
inside a TLV item read as bytes), so the accessors follow the type: Rust
has `f32`/`f64` through `from_bits`/`to_bits`, Python `float` through the
runtime's `float_from_bits`/`float_to_bits`, imported where a schema has
one. Rejected: bits in all four, which is lossless but makes every reader
convert, in the four languages differently. `f16` stays its bits in all
four, C having no type for it and Rust none that is stable. A Rust getter
behind a variable member answered `0` where the frame stops short, which
is an integer; a float's is `0.0`. Floats as a `let` operand stay refused.

### 26.1349 A float reads its IEEE 754 value in C and C++

8.1 says `f32` and `f64` are IEEE 754, and C and C++ declared their
accessors `float` and `double` -- then converted the integer bits
numerically: `(double)situ_get_be64(...)` read 1.5 as 4.6e18, and a setter
stored `(uint64_t)1.5`, which is 1. Every float field read or written
through either was wrong, in every schema since floats were typed. The
runtime has `situ_f32_from_bits`, `situ_f64_from_bits` and their inverses
now -- `__builtin_memcpy` where the compiler has it, a union elsewhere,
neither needing `<string.h>` -- and both backends reinterpret on load and
store, scalars and runs alike. `f16` has no C type and stays its bits.
The C and C++ builders refuse floats, so had nothing to fix.

Nothing compared them: the differential drivers print no float, and the
corpus holds one (protobuf's `score`, read nowhere). Rust and Python
return the bit pattern as an integer -- right about the bytes, and not
the type 8.1 names; 26.1350 gives them the value too.
Found putting `[endian]` on a float imported from Kaitai's gallery and
reading the result by hand.

### 26.1348 C hands a marked struct's order argument at every call

A struct in the order its caller's marker states takes the marker as an
argument (8.3), and every C accessor of a member read in that order takes
it too. ELF, imported with markers (26.1343), found three call sites that
handed the view alone: a `let` read its field as `raw_get(view)` and was
declared without the argument it then needed, and named by the checks
that read it the same way; a `let`'s setter stored into the field
likewise; and a delimited byte run's `_span` and `_span_from` were
declared with the member's tail while every caller hands the narrower
one its offset reaches -- the two now take that one, as a delimited arm's
have since 26.1337 (asking the member's at the call cycles, 26.815). Rust
and C++ carry the argument in the view and Python on the object, so only
C met it. The six readers agree over `/usr/bin/true`, `env` and `ls`.

### 26.1347 A one-byte endian marker compiles in C and C++

ELF's EI_DATA is one byte, so `import-ksy` maps it to `endian_marker x :
u8` (26.1343). C and C++ read a marker with `situ_get_be<bits>`, and the
runtime had no 8-bit form, so neither compiled; Python and Rust did, and
`verify`, which runs Python, passed. The runtime has `situ_get_be8` and
`situ_put_be8` now, which also serve every other `be<bits>` site a
one-byte field reaches.

### 26.1346 A variant that states its size is required whole, in all four

`variant d[len] switch (...)` with a struct arm: C, C++ and Rust framed it
in `required` through the arm the discriminant selects, so they asked for
the arm's bytes and not `len`. Twelve bytes of a 64024-byte RIFF chunk
read as a whole message (`*8`), while `validate` in all four refused the
same bytes and Python asked for 64024. 26.1157 made Python frame such a
variant by its size and said C and Rust already did: true of its run arm,
which their arm framing declines, and not of a struct arm. Each now
declines it the way Python does, and the plain length path measures it by
`len`. Found by the six-reader differential over real WAV and ZIP files
imported from Kaitai Struct's gallery; both now agree.

### 26.1345 The differential's C driver hands arguments in place

A struct taking a `parameter` is driven with invented arguments
(26.1051), and `_c_argument_tails` read which of a C function's
parameters are arguments from the END of its signature. An element
getter takes them before its index -- `get(view, arg_n, index)` -- so the
tail read from the end stopped at `index`, the call went out as
`(view, 0u)`, and the driver did not compile: no schema with a run its
struct's argument counts could be compared at all, Kaitai's PNG among
them. Each `arg_*` is now placed at its own position. Over 40 real PNG
icons the six readers then agree on every one.

### 26.1344 `import-ksy` places a run as a struct holding it

A `pos` instance that repeats -- a directory of entries somewhere after
the header, WAD's lumps, PE's sections -- was a loss: no backend builds a
run placed by `at` ("every backend reads one element here"). `example/elf`
writes its tables the way that works, the run in a struct of its own and
the struct placed, and the importer now does the same: `struct
<owner>_<member>_run` holds `items[...]`, a count read in the owner is
handed in as `n_items`, and the arguments the elements take (26.1321) are
the wrapper's, typed as the elements type them and handed on. Six gallery
imports carry one. ELF's own tables still do not: their offsets are
switches on the word size, and a variant's value is nothing an
expression names. The test places a counted table and builds it; the
four backends agree on its verdicts (the differential driver prints no
located member's contents, so agreement on what the entries hold is not
measured here).

### 26.1343 `import-ksy` maps a byte order chosen at run time to a marker

Kaitai's `endian: switch-on: _root.x` -- ELF by its `ei_data`, pcap by
its magic, EXIF by "II"/"MM", gettext by its signature -- was read as the
file's fixed order, reported, and so read byte-swapped wherever the file
is the other way: ELF has no file order, so every little-endian binary's
header came out swapped (26.1342). It is situ's `endian_marker` (8.3):
the root field becomes `endian_marker x_order;`, declared with the case
values as the marker reads them -- big, so a field Kaitai reads
little-endian has its values swapped, and a byte list (gettext's, written
as a string key) is its bytes in order -- and each type the switch
governs takes the marker as a `_root` parameter (26.1321) and says
`[endian = from(...)]`; a field with its own stated order keeps an
attribute even where it equals the file's, the struct's order not being
the file's. A switch on anything else (gguf's on a value) stays a loss.

Two other refusals met on the way, each now a reported loss rather than
an import that does not compile: a `valid` on a run (situ bounds a
number), and a `let` over a member placed by `at`, which is not in the
frame a `let` reads.

Over the gallery 186 of 194 compile, 19 with nothing lost; ELF, pcap,
EXIF and gettext carry markers. The headers of `/usr/bin/true`, `ls` and
`python3` (6.8 MB) read as `readelf` reads them -- machine, entry point,
section header offset and count. The test lays one value out in each
order behind a marker and holds both to it.

### 26.1342 `import-ksy` reads ELF's header

Three shapes kept the imported `elf.ksy` from compiling or cut it at its
header. A switch is a variant, whose value is in an arm, and a `let`
read it as a field (`tag_enum = tag`): a member under a switch is now
the variant's, as a conditional one is (26.1323). Kaitai's `%` is
Python's, and `-len_name % 4` pads to four; situ refuses a negative
dividend, so `-x % n` over an unsigned `x` is written `(n - (x % n)) %
n`, the same for every such `x`. And ELF's types under `header` read
`_root.header.bits`, which the root cannot hand to the member it has not
read: a `_root.m.x`, `m` a member of the root, is answered by the struct
`m` is -- its own `x` -- and handed on from there, the want going no
further up.

Real `/usr/bin/true`, `env` and `cat` now read their 64-byte ELF64
header; the program and section headers are `pos` instances that
repeat, a run placed by `at` no backend builds, and stay a loss. And the
header's numbers are byte-swapped on a little-endian file: Kaitai's ELF
chooses its byte order at run time (`endian: switch-on`), which the
importer reads as fixed and says so -- situ's `endian_marker` is the
shape that would carry it, not yet mapped.

### 26.1341 Rust refuses two labels of an enum it would merge

26.1331's refusal, one level in: an enum's labels are its Rust variants,
`_pascal` of each, so `gsm610` and `gsm_610` in one enum are both
`Gsm610`, which rustc called "defined multiple times". `generate`
refuses the pair now, naming both labels. No corpus schema is refused;
26.1340 keeps the importer from writing such a pair.

### 26.1340 `import-ksy` spells an enum's labels apart in every backend

WAV's format enum has `gsm610` and `gsm_610`, both Rust's `Gsm610`, and
rustc called the import's enum "defined multiple times". Labels were
deduplicated by their exact spelling, so a second one that collided only
in Rust's PascalCase survived, and one that collided exactly was dropped,
taking any case that named it with it. Each enum now fixes its labels'
spellings once, in the spec's order, a number after one Rust would merge
(`gsm_610_2`), and an expression naming a label asks the enum for its
spelling.

### 26.1339 A run's condition negating a number compiles in Rust

`group groups[] while (!(has_next))` -- Kaitai's `repeat-until: not
_.has_next`, imported -- rendered in Rust as `!(element.has_next() as
usize)`: Rust's `!` is bitwise on an integer, and an `if` takes a bool,
so three imports did not compile. Where `!`, `&&` or `||` has a number
for an operand, the condition is rendered over its tree, a number being
its non-zero-ness as in C and Python; one made of comparisons renders as
before, so the corpus's Rust is byte-identical. All four count
`while (!(c))` alike, and the test fails with the change stashed.

### 26.1338 Rust binds an argument nothing reads

A struct may declare a parameter and read it nowhere -- `import-ksy`
declares one per `_root` path a struct reads, and the member reading it
may be one the import could not say. Rust's `required` takes the
struct's arguments where a member is variable, and took this one and
read it nowhere: `unused variable` under `-D warnings`, five imports. As
C's pass does (26.1337), `bind_unused_arguments` writes `let _ = arg;`
for each `arg_` a function's body never names. Generated Rust is
byte-identical over the corpus; the test fails with the change stashed.

### 26.1337 C's accessors take the arguments they read, and void the rest

Kaitai's structs take several parameters each once imported (26.1321),
and nine imports' C did not compile over two shapes:

- **A parameter taken and not read.** An accessor that reads any of its
  struct's arguments takes the whole tail, and one sizing a member by
  one of four took three it never read -- in `_len`, an arm's getter, a
  `_view`, and five more families. `_argument_unused` voids them where
  an emitter calls it; a last pass over the generated text,
  `void_unused_arguments`, now voids every parameter a body never names,
  the same rule, so the next family needs no fix of its own. Every
  corpus header and source is byte-identical, which is what says the
  corpus had no such body.
- **An argument read and not taken.** A delimited run in an arm behind
  a member a parameter sizes is placed by the argument, and its `_len`,
  `_span` and `_terminated` were written `(situ_view_t view)` (uf2's file
  name). They take the tail the offset reaches now, `_reaching_tail` --
  not the member's, whose predicate asks the length renderer and cycled
  back into this one (26.815; tried, `RecursionError`) -- and their two
  outside callers pass the same.

### 26.1336 A named value over fields that place a member has no setter

The same mistake one struct over (26.1335): s3m's `swapped_u3 { u8 hi;
u16 lo; let u64 value = lo | (hi << 16); }` is what another struct places
a sample by, `at (ptr.lo | (ptr.hi << 16)) * 16`, so writing `lo` or
`hi` moves that sample, and their C setters take the message to bump
its generation (12.3). The value's setter called them with the view
alone, ahead of their definitions. `let_split` takes the struct's
`invalidating_members` now and declines a field among them; C, C++ and
Python pass their own, Rust -- which needs no generation, the borrow
checker refusing the stale view -- computes it so the four decline the
same values. The test fails with the change stashed; generated code in
the four languages is byte-identical over the corpus.

### 26.1335 A named value over a discriminant has no setter

`let u64 pos_int7_value = b1;` -- msgpack's, imported from Kaitai's
gallery -- split back into `b1` (26.1061), whose setter is not the plain
one: writing a discriminant re-selects the arm, so C's takes the message.
The value's setter called `b1_set(view, value)` ahead of that definition,
and C did not compile. `let_split`, which decides for all four, already
declined a field a checksum covers or a version gates; it declines one
whose mutate axis gives it no in-place setter, and a variant's
discriminant, too. The test compiles the shape in C with no value
setter, and fails with the change stashed; generated code in the four
languages is byte-identical over the corpus.

### 26.1334 A run counted by an expression over an argument compiles in C

`frame frames[last_frame + 1]` (nt-mdt), with `last_frame` handed down:
the run's walk stops at the count, so `_at`, `_next` and `_fits` call
`_count(view, arg_last_frame)`, and `_reaches_own_argument` gave them
the argument only where the count was the bare argument -- ZIP's
`entries[count]`, the case 26.1177 met. An expression over one sets no
`sized_by`, and `arg_last_frame` was undeclared. The count expression is
asked too now; C++ and Rust compiled it already. Generated code is
byte-identical over the corpus.

### 26.1333 A run to `remaining` placed by `at` reaches the message's end

`u8 payload[remaining] at off` -- LUKS's payload, Kaitai's `size-eos` at
a `pos` -- had no length two backends agreed on, and nothing had said
what it should be. C named a `_offset` a located member never gets and
did not compile; C++, Rust and Python measured the frame past the
member's frame offset, which a member placed elsewhere does not have,
and read that many bytes at `off`: none, the struct's frame ending
before it -- except in Rust, whose driver's frame was the whole message,
so two backends "agreed" by accident. Decided here, from the one reading
a run to the end placed in the message can have: from `at` to the end
of the message. All four read that now -- an empty run where `at` is the
message's length, a refusal past it -- and the test holds four
placements in all four and fails with the change stashed. Generated code
in the four languages is byte-identical over the corpus.

### 26.1332 `import-ksy` names nothing two backends would merge

The importer made two of the names 26.1331 is about. A second enum of
one name, in another type, was uniquified by a trailing `_`, and derived
names were built on an escaped one (`header_` + `_frame`). Now a
declaration falls back to its path's name and then a number, and a name
is taken if Rust's PascalCase of it is; derived names are built on the
name less its escaping `_`. Kaitai's iNES has `tv_system` twice, imported
as `tv_system` and `header_f10_tv_system`.

### 26.1331 Rust takes the schema's names, and refuses two it would merge

Compiling the Rust generated for the gallery's imports found two faults
of naming. A member whose name ends in `_` -- how `import-svd` and
`import-ksy` both escape a word situ keeps, `type_` -- and an accessor
suffix of this backend's make `type__bits`, which rustc's
`non_snake_case` refuses under `-D warnings`: 50 of the imports did not
compile for it. The names are the schema's, so the lint is allowed in
every generated module (`CLIPPY_ALLOWED`), as `schema_module` already
allowed it on a module named in capitals (26.1283).

And `_pascal` drops underscores, so `tv_system` and `tv_system_` are both
`TvSystem`: rustc said "defined multiple times" about a schema situ had
accepted. `_pascal`'s own comment said a collision is the compiler's to
report (0013), and nothing reported it; `generate` now refuses two
structs or enums Rust would name alike, naming both, as C refuses two it
would spell alike. No corpus schema is refused. The test compiles a
`type_` enum member under `-D warnings` and holds the refusal; both fail
with the change stashed.

### 26.1330 Four shapes from Kaitai's gallery compile in C

Compiling, under this tree's `-Wall -Wextra -Werror`, the C generated
for the schemas `import-ksy` made of the gallery found valid schemas
whose C did not compile, in four shapes the corpus does not have:

- a run its parameter counts, of elements wider than a byte (rpm's
  `u16 values[num_values]`): `_count` called `_len(view)` without the
  argument `_len` takes, and the element getter took the argument and
  read nothing. The count passes `_member_args`, the getter `(void)`s
  what it does not read (`_argument_unused`, as the other accessors do);
- a `let` reading no field, a constant mask (gettext, xar): `(void)view`;
- an arm of a sized variant reading one of its struct's two parameters
  and taking both (android_sparse): `_argument_unused` again;
- the one-pass check measuring a delimited run in an arm, behind a
  member of no fixed size (gzip's optional name): the length from the
  cursor named `<arm>_span_from`, which no arm has, since an arm's
  offset is not the struct's to measure. The check falls back to the
  ordinary one for a variant with a delimited arm, as for any member it
  cannot measure (26.1318).

All six readers agree on the gzip and constant-`let` reductions; the
test compiles all four and runs the parameter-counted run from C. It
fails with the change stashed, and generated C is byte-identical over
the corpus.

### 26.1329 `import-ksy` keeps Kaitai's grouping

Kaitai binds as Python does -- comparisons looser than `&`, `|` and `^`,
`not` looser than a comparison -- and situ as C does, the other way
round (`parser.PRECEDENCE`). The importer copied an expression's text,
so `val_1 & mask == 1`, gettext's flag, became `val_1 & (mask == 1)`
and compiled: a different reading of the same bytes, nowhere reported.
Every operation is written in its own parentheses now, the outermost
pair dropped, and `not` binds at Python's level: `!(a == b)`. Found
reading the generated C of the imported gettext schema while chasing a
compile error in it. The test holds five expressions, four of which read
differently before; the gallery's counts are unchanged.

### 26.1328 Python says a pinned brace

Python's refusal for a pinned run quotes the literal as written inside
an f-string, and a `{` or `}` in it opened a replacement field:
`preamble u8[1] = "{"` -- PHP's serialized mapping -- made `situc build
--target python` stop on "a raise that never completes", the emitter's
own check that the raise it wrote parses. The literal's braces are
doubled in the message now. Found by running every command over the
schemas imported from Kaitai's gallery (26.1320); the test builds a
`"{}"` preamble and holds both the pass and the refusal's text, and
fails with the change stashed.

### 26.1327 `import-ksy` puts a run under a condition in a struct of its own

An `if` on a run of structs became a variant arm holding the run, which
no backend walks and which 26.1326 refuses where the elements recurse.
The importer writes 26.1326's remedy instead: `struct <owner>_<member>_run
{ parameter u64 n_items [stream]; T items[n_items]; }` in the arm, the
count handed in where the data sets it. A run whose elements take
arguments is left as it was, since those read what the wrapper cannot
see. The test's `GUARDED` holds both arms, the member after in place.
Over the gallery the counts are as before -- 182 of 194 compile, 19 with
nothing lost -- and MagicaVoxel, the shape's origin, still compiles.

### 26.1326 A run in an arm whose elements recurse is refused

No backend walks a run in an arm of its own: C's `_has_length` says so,
and a run of a struct outside the cycle is declined alike in all four.
One whose elements lead back to the struct holding the variant --
MagicaVoxel's chunk, `default: chunk children[remaining];` -- is what
the recursion is measured through, and there the four came apart: C++
and Rust named `_count` and `extent` functions they never wrote and did
not compile, Python raised `AttributeError` from `validate` (its nesting
probe called `children_count`), and C's one-pass check crashed `situc
build` until 26.1318. Fixing three generators to decline it would have
left a schema nobody can read, so `resolve` refuses it, naming the
remedy: the run in a struct of its own, that struct in the arm -- built
in all four, and judged alike (`validate 0` to the bound, refused past
it). Corpus schemas are untouched, and so are the 274 tests that build a
recursive struct.

### 26.1325 `import-ksy` writes a run of strings as a run of structs

`type: str` or `strz` with a `repeat` -- a table of names, a list of
tags -- cut 23 structs in the gallery: situ has no run of byte runs. It
has runs of structs, so each element is `struct <owner>_<member>_item`
holding one `u8 value[...]`, read up to its terminator or to a length
the run hands every element as `parameter u64 n_bytes [stream]` where
the length is not a constant (0068's runs hand one value to all). The
test's `STRINGS` holds a sized run and a terminated one, the member
after them in place. Over the gallery 182 of 194 compile, 19 with
nothing lost.

### 26.1324 `import-ksy` reads what a spec imports

33 gallery files import types from others -- `/common/dos_datetime`,
`/common/vlq_base128_le`, WAV's whole body from `riff` -- and 26.1320
cut every struct at the first one. `translate` takes a resolver now, and
reads each import in as a type of the root under its `meta.id`, in its
own byte order, its own imports in turn; one it cannot find is said, and
cuts only what uses it. `situc import-ksy` resolves as Kaitai does: a
relative name beside the importing file, an absolute one (`/common/x`)
under each `-I DIR`, and -- so a checkout of the gallery needs no flag
-- under every directory above the file.

Two things the larger schemas showed: a discriminant read as a number (a
parameter, or a field whose enum was left off for its byte order) takes
an arm's label as the label's number, which situ accepts on an enum
discriminant as well; and the struct gathering a bit run is named
`<struct>_bit_group_<n>`, since `<struct>_bits_<n>` is also the C
spelling of the member holding it.

Over the gallery 182 of 194 compile, 17 with nothing lost. A real WAV
now conforms (its RIFF frame: the chunks inside are Kaitai `io:`
substreams, still a loss), and the 40 real PNG icons, a real ZIP and a
real gzip still do. The tests read one absolute and one relative import,
through a resolver and through the command with the gallery's layout.

### 26.1323 `import-ksy` reads gzip's shapes

Three of Kaitai's commonest forms that 26.1321 still cut a struct at:
an `if` on a flag inside a member struct (`flags.has_extra`), which a
variant switches on as it would `hdr.type`, once the path is checked to
reach a number every message has; an `if` comparing an unsigned number
with zero (`version > 0`, `>= 1`, `< 1`), which is one arm against the
rest; and `size: _io.size - _io.pos - K`, the rest of the frame less a
trailer, which is situ's `[remaining]` before fixed members (26.669)
where the members after it take exactly `K` bytes, and is said
otherwise. A member read under a condition is the variant's, so an
expression after it naming it is a loss, as situ would refuse it.

Over the gallery 181 of 194 compile, 16 with nothing lost. Kaitai's
`gzip.ksy` now imports whole but for its bit-field enum, and a real gzip
file from `/usr/share/info` conforms: its body, inflated, is 300,631
bytes whose CRC-32 is the trailer's -- which is how 26.1322 was found.
The test's `TAILED` is the three in small, held to a vector with nothing
lost, and a trailer of the wrong length is reported.

### 26.1322 A member named after a `[remaining]` run keeps its bytes

A run to its frame's end leaves the fixed members after it their bytes
(26.669), and `_leave_the_tail` found those by path, skipping the run's
own rows with a bare prefix: `g.body_crc32` starts with `g.body`, so a
trailer named after the run dropped out of the tail, and the run took
its bytes -- in all four backends and both walkers, which share the
layout, so no differential could see it. Kaitai's `gzip.ksy` names its
trailer `body_crc32`; a real gzip file's body came out four bytes long
and its CRC and length were read from the wrong place. The rows under a
run are `body.x` and `body[]`, and both are spelled out now. The test
holds `body_crc32` and `bodyx` in all six readers and fails with the
change stashed; generated C and Python and every packed image are
byte-identical over the corpus, which had no such name.

Looked for the shape elsewhere: every other `startswith` on a path in
`situc` ends its prefix in `.`; the one on a C identifier, `fuzz.py`'s
`_declares_any`, takes a false yes on purpose and says so.

### 26.1321 `import-ksy` hands down what Kaitai reads up the tree

Kaitai reads up the tree -- `_parent.path`, `_root.path` -- and types
take `params`; 26.1320 lost all three, the largest loss over its
gallery. They are situ's parameters (0068): a struct takes `parameter
<number> parent_<path> [stream];` for each `_parent.path` it reads, and
every struct holding it hands the value from its own fields; a
`_root.path` is carried through every struct between the root and the
reader, the root handing it; a declared `params` entry is a parameter
its `type: t(a, b)` hands by position. `[stream]` is what 0068's
provenance rule asks of a parameter that moves bytes, and the value is
always a parent's field or a parent's own `[stream]` parameter.

Three things situ's parameters are not, each turned up by the gallery:
a parameter is a scalar, so it takes an enum's number and an arm or an
`if` comparing one is written with the label's number; a `let` reads
the frame's own integers, so a value instance reading a parameter is
written as its expression where it is read; and a `valid` the importer
cannot say, or an enum it cannot find, no longer cuts the struct, since
neither moves a byte -- the member is kept and the report says what it
accepts that Kaitai refuses. `repeat-until: x or _io.eof` is `while
(!(x)) | end`, and where `x` cannot be said the run reads to its frame's
end, saying where Kaitai stops.

Over the gallery, against 26.1320: losses reading up the tree 292 to
156, struct cuts 493 to 442; 177 of 194 compile, 15 with nothing lost.
**All 40 real PNG icons from `/usr/share/icons` conform** to the
imported `png.ksy`, the chunk run handed IHDR's colour type and depth;
a real ZIP still conforms. A PNG with bytes appended after `IEND` is
refused, as reading to the end says it will be. The test's `UP` is the
three forms in small, held to a vector, with nothing lost.

### 26.1320 `import-ksy`: a Kaitai Struct description as a schema

Section 3 sets Kaitai Struct beside situ as the nearest language for
binary formats, read-only; its gallery holds 194 formats, and a format
described there should not need describing again to get situ's writers,
checks and capability map. `situc import-ksy format.ksy -o format.situ`
is the third importer, after `.proto` and SVD, and behaves as they do:
what it cannot say is named, the schema is written only with
`--accept-lossy`, and it is compiled before the command succeeds.

**The YAML is read by situ's own reader** (`ksy.load_yaml`), the block
subset Kaitai's files use, since a dependency needs a decision record
(section 22) and the subset is small: all 194 gallery files read exactly
as PyYAML reads them, checked file by file.

**What maps** is most of it: `seq` as members, `types` flattened to
structs, enums open (`default = pass`), integers and floats with their
byte order, `bN` bit fields padded to the byte as Kaitai aligns,
`size`/`size-eos`/`terminator`/`strz`, `contents` as a preamble, the
three `repeat`s, `if` on a number against a constant as a variant with
an empty arm, `switch-on`, a sized type as a sized variant (26.1040),
`pos` instances as `at`, integer value instances as `let`, `_sizeof` as
`size()` (which found 26.1317), a value instance of another struct as
its expression over that struct's fields, and a bit run after a member
of no fixed size gathered into a struct of its own, whole bytes, where
situ would refuse its position.

**A loss never moves a byte.** The first version left an unsayable
member out, and ZIP's local file header was read four bytes early from
its modification time on (`dos_datetime`, an imported type). Now a
member with a size keeps its bytes (`u8 x[size]`); one without has no
known end, so its struct is cut there and the report says how many
members went unread; a cut struct has no extent, so a member holding one
unsized cuts its own struct in turn -- known only once a struct is
written, so the translation runs to a fixed point. A difference or a
signed value in a size is held at zero, which accepts what Kaitai
refuses, and is reported.

**Measured over the gallery** (scratch, not committed): 182 of 194
compile, 14 of them with nothing lost. The largest losses are `_parent`
and `_root` (224 members, and most of the members needing one) --
situ's parameters (0068) are the shape for it, and that is the next
step -- then `if` over an expression, `_io`, and parameterised types.
**Held to real files**: a 90 KB ZIP from `/usr/share` conforms to the
imported `zip.ksy` whole; PNG, GIF, BMP, WAV and gzip read the prefix
up to where each is cut, and say where. The test is a `.ksy` with each
mapped construct once and a vector laid out by hand; it also found
26.1318 and 26.1319 on the way.

### 26.1319 `verify` judges a vector against an empty struct

Whether a struct's `at` takes a length was read from `SIZE_BYTES`, and an
empty struct's is 0: read as "variable", the length was offered and `at`
refused it, a `TypeError` reported as a fault in situc rather than a
verdict on the bytes. It is asked of `at`'s signature now; the attribute
alone would not do, since a variable struct's class carries one too.
Met verifying a real WAV file against a schema imported from Kaitai
Struct's WAV: an empty root, its body in a file the import does not read.

### 26.1318 C's one-pass check falls back where C writes no extent

A recursive struct whose run of itself sits in a variant arm --
MagicaVoxel's chunk, its children to the chunk's end -- has an extent by
the layout (`extent_parts`) and none C writes, since no backend walks a
run in an arm. Held as a plain member of another struct, C's one-pass
check took `_has_length`'s yes and asserted on the missing function:
`situc build --target c` crashed on `struct top { u8 v; chunk main; }`
where `--no-one-pass` declines the member. `_plain` asks for the extent
it will call and refuses the struct otherwise, which falls back to the
ordinary check, as any member it cannot measure does. Asking
`_struct_extent` from `_has_length` instead was tried and re-entered a
recursive struct's extent: `example/json` did not build in 120 s.
Generated C is byte-identical over the corpus. **Superseded in part by
26.1326**, which refuses the shape in `resolve`, before any backend: the
fallback stays, and no legal schema is known to reach it, so its test
went with the shape (the gate caught the two disagreeing, g130).

### 26.1317 `size` of another struct sizes a member, in all six readers

`u8 ext[h.len - size(hdr)]` -- a header stating a length that counts
itself, Kaitai Struct's `hdr._sizeof`, in a dozen formats of its gallery
-- solved, and then: C raised `UnknownName` out of `situc build`; C++,
Rust and Python left `ext` with no accessor ("cannot resolve yet"); and
the packer recorded it unencodable, so both walkers could say nothing.
`traverse.size_term` answered `size` of a member and of the struct
itself, and nothing else. A struct of one size is now that constant in
the backends (`size_term`) and in the image (`Program.struct_sizes`),
read as the solver reads `size(X)`: a struct's name first, a member of
that name second. All six agree on `x.n + size(x)` where `x` names both
a two-byte struct and a member of another type, and on the cases in
`test_size_of_another_struct_sizes_a_member.py`, both of whose tests
fail with the change stashed. A struct of no one size never reaches the
backends: the solver refuses it. Generated C and Python and every
packed image are byte-identical over the corpus, which names no such
size.

### 26.1316 A slice's bit may name a constant

openmlx4's slot is the address bit `log2chunk` names, and that is the
image's: a slice's bit had to be a literal, so a failsafe rule held for
one chunk size and every other card needed a copy of it. A slice bound
may now name a `const` -- `[addr[SLOT] -> new]` -- resolved by the trace
check after `--define`, so one rule serves every card and the trace's
own chunk size is a flag. A name no constant defines is reported once.
Wellformed checks a slice's range only where both bounds are literal;
a named one is the trace check's to resolve. The test moves the burn in
small up one bit: it passes under `--define SLOT=17` and is refused
under the schema's 16.

### 26.1315 A condition at a sequence's use constrains the accesses inside it

openmlx4's burn programs through `data_in`, which its reads share, so
"every program lands in the new slot" could not be said of `data_in`
without saying it of the verify's reads. A use now carries conditions:
`program [flash_addr [addr[19] -> new] where (addr != new << 19)];`
adds those field values, bindings and condition to every access to
`flash_addr` inside that `program`, at any depth, a nested use carrying
them on. Conditions on a register the sequence never touches do
nothing; one naming an unknown register or field is refused.

With 26.1314's bindings this states the failsafe order: a binding
unifies, so `[addr[19] -> new]` at every program holds them all to one
slot; the magic is the program `where (addr == new << 19)` after the
`repeat` of those that are not; a `read_flash` before the `repeat` of
them makes the verify at least one read; the boot pointer is a write
with `-> new`; the old magic a program `where` the slot bit differs.
The burn spans many SEMAP63 sessions, so it is a root of its own beside
a read-only session's, and it must open with what a read-only session
never does (a write-enable or a program), or a query would wander into
it: longest match does not return to a shorter root's end once a
longer one took the next access. The test is the burn in small, and
three of its seven fail with the conditions ignored.

**Held to openmlx4's real burn** (scratch copy of its `crspace.situ`,
its `flash` root split into a read-only root and the burn): the
961,218-access trace is 67 read-only sessions and one `failsafe`
spanning 95 sessions and the boot write, 0 problems, 11.6 s. Four
broken burns cut from it are each refused at the access that breaks
the order: the boot pointer on the old slot, the boot pointer before
the image is written, one program into the running slot, the old magic
never cleared. The trace corrected openmlx4's account in one place: the
magic is programmed after the image is read back, not before. The
first attempt put "not the magic's address" on whole write sessions and
refused the erase of the slot's first sector -- the condition belongs on
`program` inside, and a condition that failed is now named as such,
with the bindings, rather than as what could have come next.

### 26.1314 A sequence binds a value from the trace

openmlx4's failsafe burn is an order over the VALUES written -- every
program into the slot the card is not booting from, the boot pointer
moved there only afterwards -- and which slot that is, the trace says.
A sequence could hold registers to literal values and nothing else.

A step now binds and conditions. `[f -> name]` (or a slice, `[f[7:0] ->
name]`) binds the bits at the access that finishes the step, for the
rest of the instance; a name already bound is held to its value
instead, so `write token [value -> t]; read token [value -> t];` states
a value read back unchanged. `where (expr)` must hold of that access,
over its register's fields, the instance's bindings and the schema's
constants and enums, in that order of precedence, so a constant the
trace's card decides comes in by `--define`. A `where` naming none of
those is reported once, not as every instance failing. `lock` and
`unlock` take neither. Instances bind afresh; a step with neither
costs what it did. `->` is a new symbol; no valid situ had a `-`
followed by `>`.

Rejected: a binding scoped to one `repeat` iteration (one rule for
every construct is easier to read than a per-construct one; `where`
states a per-iteration condition), and ranges as a syntax of their own
(openmlx4's slot is every other chunk, one address bit -- a range would
not have said it, an expression does).

**What the failsafe still needed, and the design for it** -- built as
26.1315. The burn's write to `flash_addr` sits inside `data_in`, which
`read_flash` shares, so "in the new slot" cannot be said of `data_in`
without saying it of the verify's reads too; and the burn spans many
`flash` transactions. The plan is sequences with arguments --
`sequence program(slot) { data_in(slot); ... }`, the argument a name
or an expression the callee's conditions use -- and a root sequence
over a whole burn, its bindings living across the transactions it
names. The two facts that decide its shape are in openmlx4's tree: a
burn does not hold SEMAP63 for its length -- its trace completes 162
lock sessions -- and the running slot is found by reading each
candidate's magic through the gateway (`omlx4_fs2_find_images`), the
boot pointer register being written only, at the end, as `new_start <<
8`. So the rule binds the NEW slot from the burn's first program rather
than parsing magic reads: every program and erase in it until the boot
write, the magic at its base programmed last, the verify's reads, the
boot pointer written with it, then one program outside it (the old
magic). What it needs beyond 26.1314 is a condition at a sequence's
USE on the accesses to one register inside it -- `program [flash_addr
where (...)]` -- since `data_in` is shared with the reads, and a root
spanning lock sessions beside the one that matches a single session.

### 26.1313 A relation and its conversation are checked in every language

C's `gen-checks` runs a relation's predicate on two zeroed messages,
which agree on every equality its key states, and on a pair whose first
is all 0xff, which agree on none; and asks its conversation table to
match a reply to its request, to forget it once matched, and to refuse
a reply nobody asked for. C++, Rust and Python generated the predicate
and the table and checked neither, and Rust's suite also listed its
framing reader as deferred, so a user writing a relation in any of the
three got no check of it. Run 56 parked this as "matching is tested per
language already" -- true of the project's own tests, and no answer for
a user's relation, which is what `gen-checks` exists for.

All three now emit C's checks, from `relation_subjects` and
`conversation_subjects` in `c/checks.py`, which also decide C's own
declines -- C's output is byte-identical over the corpus -- and Rust
checks its framing reader as C and C++ do, leaving one kind declined (a
nested start). A suite includes, imports or names the relate and
converse layers only where a check reaches them, so the corpus check
harnesses build `--layer converse`, which every corpus schema builds in
all three. The test generates example/dns's suite in each language,
requires it to pass, and then breaks one layer at a time -- a predicate
that accepts any pair, a table that keeps a matched request, a Rust
reader that never reports a message whole -- and requires it to fail.

### 26.1312 Rust compares a text number, and no suite declines a vector

A generated vector suite that cannot compare an expectation says so in
its header -- "N are NOT compared, and why" -- and passes, so a gap in
one language is a comment nobody reads. Counting those comments over
the corpus found one left after 26.1311: Rust declined the 28 text
numbers in cpio and ustar, "whose getter is fallible", while C, C++
and Python compared them. The getter returns `Result<u32>`, the shape
a varint's already had (26.1181), so the comparison is against
`Ok(n)`. A sabotaged cpio `header.mode` fails the Rust suite.

`test_no_vector_suite_declines_an_expectation` generates every corpus
suite in each language and refuses any that declines one, naming the
schema and the reason; against the old Rust emitter it names cpio and
ustar.

### 26.1311 A byte run the data sizes compares as bytes in every language

`u8 opts[hdr.length]`, `u8 trailer[remaining]` and a run to a delimiter
have no count in the layout, so the vector helpers shared by the four
`gen-tests` targets did not see them as byte runs. C declined them
(26.1183) and said the other three compared none; they compared one as
a NUMBER wherever its value looked like one -- `trailer = 99` against
a memoryview in Python, a span in C++, a slice in Rust, never equal --
and declined it silently where it did not. `situc verify` read both as
bytes. Nothing in the corpus named one until example/message gained
vectors, and its suites then failed in three languages.

`unfixed_run` and `unfixed_byte_run` in `situc/codegen` are the one
predicate: such a run is never a number, and where its elements are
bytes every target compares it as bytes at whatever length the vector
gives -- C through `_len` and `_ptr`, the others through the slice its
getter already returns. The test generates example/message's suite in
each language as written, where it must pass, and with `opts` and
`trailer` one byte wrong, where it must fail.

The same run gave ten of the eleven examples that had none golden
vectors, laid out from their RFCs or by hand -- Ethernet, IPv4 with RFC
1071 checksums, ICMP, IPv6 extension headers, SLIP, the telemetry
frame, the message, pickle's UTF-16 string, S-expressions and the
keystore, sealed with AES-256-GCM under a stated key. `register` has
none: it describes MMIO, whose traces are its vectors (26.1265).

### 26.1310 A preamble is checked to be enforced in every language

A reserved run pinned to its bytes is a preamble -- PNG's eight-byte
signature, gitidx's magic -- and C's `gen-checks` requires `validate`
to refuse one broken. C++, Rust and Python declined it in their
reserved checks "as a pinned run, whose check is the pin", and their
pin checks skip reserved members: a promise the code did not keep, so
nothing checked a preamble in any of the three. The reserved checks now
hand a pinned run to the pin check under C's name. Every corpus suite
passes, and the test makes each language's `validate` stop comparing
PNG's signature and requires the check to fail.

### 26.1309 A sealed region's gate is checked in every language

C's `gen-checks` requires a sealed region to give no view of its
interior before its tag verifies and one after: the half of the stage
gate (14.3) a running test can reach -- that reaching it unverified
does not compile is the other half. C++ (`with_x(verified, fn)`, which
must not call `fn`), Rust and Python (`open_x(verified)`) asked
nothing. They ask it now, where the emitted class has the gate. Every
corpus suite passes, and the test makes each language's DTLS record
gate open whether or not the tag verified and requires the check to
fail.

### 26.1308 A tag's covered span is checked in every language

C's `gen-checks` bounds each tag's `_covered` span by the bytes the map
says the tag covers -- it may reach further, a codec's expansion being
its own business, but it may not leave any out or leave the message --
on an instance that satisfies the schema, since a zeroed IPv4 header
breaks `ihl >= 5` and puts the options' end before their start. A span
that collapsed or started late is an authentication gap no other check
sees. C++, Rust and Python each have the accessor and asked nothing.

They ask it now, over each backend's own baseline, where the emitted
class has the accessor: a sealed region's tag is reached through its
gate, and edges' `sealed_self_sized` has none -- the Python port first
called it regardless, and the corpus run said so. The covered range is
`instance.covered_span`, C's output byte-identical. The test starts
IPv4's checksum span one byte late in each language and requires the
check to fail.

### 26.1307 A bit field is checked to decode its own bits in every language

C's `gen-checks` writes a known pattern into a field's bits, placed by
`placed_bytes` -- the map's own bit arithmetic, which knows a field's
bit order -- and demands the number back. C++, Rust and Python asked it
of byte-aligned integers only, where `int.from_bytes` is a decoder
independent of situ; bit fields declined, so 208 corpus fields -- CoAP's
version, IPv4's header lengths, TCP's flags -- were checked in C alone,
and bit order is where a reader most often goes wrong. Each now places
a bit field's pattern as C does and reads it back (an enum's through
`int`, `static_cast` and `_bits`). Every corpus suite passes, and the
test reads CoAP's version in the other bit order in each language and
requires the check to fail.

### 26.1306 An enum field's setter is round-tripped in every language

No language's `gen-checks` wrote an enum-typed field. C declined it
because "enum-typed setters take the enum, not an integer", and the
other three because their round trip wrote the integer 1, which need
not name a member. A setter converts the enum to bytes -- Rust's
`value as u64`, C++'s `static_cast`, Python's `int()` -- and a mapping
that wrote the member's index rather than its value would pass every
check there was.

Each language now writes a member chosen by one shared rule
(`codegen.enum_round_trip_member`, over the resolved enum values): one
whose value is not its position, else the last. C casts it to the
enum's type, C++ to the setter's, Rust names the variant and reads the
value back through `_bits`, Python assigns the number. The test makes
each language's setter write one less than it is given -- `read = 1`
written as 0, its position -- and requires the round trip to fail.

### 26.1305 A struct's dirty mask is checked in every language

`DIRTY_MASK` is how a caller asks about one struct's obligations, since
`transmittable` answers for a whole message, and a deliberate
off-by-one in it went unnoticed until C's checks held it to the union
of the obligation bits. C++, Rust and Python publish the same mask and
held it to nothing. Each now requires every obligation bit to be one
bit, distinct from the others, and the mask to be exactly their union;
Rust's constants are on the `Mut` view, the one a covered write goes
through. Every corpus suite passes, and the test widens each language's
mask by a bit and requires its check to fail.

### 26.1304 A covered write is checked to mark its tag in every language

C's `gen-checks` writes a field a tag or checksum covers and requires
the tag stale and the message untransmittable until it is finalized --
the claim `auth = Covered(o)` makes, and the security-relevant half of
the runtime. C++, Rust and Python track the same dirty bits and asked
nothing. They ask it now: Python through `set_x(msg, 1)`,
`x_is_dirty()` and `msg.transmittable()`; C++ through the same names on
the message; Rust through the `Dirty` its setter is handed. Tags only
-- a derived field's recompute writes bytes, and C asks that alone --
and where a field is covered by several tags, every one is finalized
before the message must be transmittable again.

The field each check writes through was chosen in C by a predicate
whose comment called it "the SIXTH place that enumerates a covered
write"; it is `instance.covered_writes` now, C's output byte-identical,
and the ports ask `instance.tag_writes`. C 25 checks over the corpus,
the other three 22 each; every corpus suite passes, and the test makes
each language's covered setter mark nothing and requires its check to
fail.

### 26.1303 An array's stride is checked in every language

C's `gen-checks` reads a wide scalar array's last element from the bytes
its index puts it on, and measures a struct array's element 1 one
element size past element 0: a stride that drifted leaves element zero
right and every later one wrong while each still round-trips against
itself. C++, Rust and Python asked neither. C++ and Python ask both now;
Rust the scalar one, the struct spacing asking where a sub-view starts,
which Rust declines. Every corpus suite passes in all three, and the
test widens each language's stride by a byte and requires its check to
fail.

### 26.1302 C asks a delimited member's scan in an unbounded struct

C asked 26.1301's delimiter checks of 3 members where C++, Rust and
Python ask 20: only in a struct with a bounded extent, and 26.1293's
prefix path for an unbounded one passed delimited members over. It asks
them there now, over a buffer holding the struct's least extent past
the content, 18 to the others' 20; `make test-c` passes, and the new C
test requires a scan one byte long to fail.

### 26.1301 A delimited member's scan is checked in every language

C's `gen-checks` plants a delimiter after three bytes and requires the
member to stop there and say it was terminated, then requires it to say
it was not where no delimiter is: both, because a length returning the
whole buffer passes the second alone. C++, Rust and Python asked
neither, and every one of them scans (`X_len`, `X_terminated`). They do
now, for a delimited byte member at the start of its struct, over a
buffer holding the struct's least extent past the content -- edges'
`declared_fixed` keeps sixteen bytes after its delimiter, and a fixed
nine-byte buffer took no view in any of the three. Each suite passes
over the corpus, and the test makes each language's scan report one
byte more than it found and requires the stop check to fail.

C itself asked it of 3 members where the others now ask 20; 26.1302.

### 26.1300 One instance places an unbounded struct's members in every language

C's `gen-checks` builds one instance of a struct with no worst case --
every driver given two elements -- and asks each run and nested struct
where it starts, against offsets summed from the chosen sizes: the one
check of the offset functions such a struct exists for. C++, Rust and
Python asked nothing. The four-way differential holds those offsets on
every corpus vector, but a user's own schema has no vectors until they
write some, and `gen-checks` is the scaffolding they get first.

The arithmetic moved out of C into `codegen.instance` -- the drivers,
each member's size, the offsets, where the walk stops and the bytes a
delimiter needs -- with C's output byte-identical over the corpus.
Python asks it of its own accessors: a run through its `_offset`, a
nested struct through its view's `_at`, each only where the emitted
class has it (asked of the module text, not re-derived). 31 structs to
C's 37, 78 offsets; the corpus suites pass, and the new test breaks one
run's offset and requires the check to fail. Plain scalars are not
asked, as C does not ask them: past a variable nested member the plan
takes its least extent, which holds for the run starts and not for a
separator read past whitespace -- json's `sep` read 0 where it was put.

The port found a fault in C's check. Drivers were set in name order,
and setting one moves what follows it: in a struct where `n` sizes the
run ahead of `count`, `count` was set first at byte 1 and `n` then
moved it onto zeros, so the check failed a correct accessor. They are
set in layout order now. No corpus struct had two drivers that way
round.

C++ and Rust followed: C++ sets each driver through `set_x(msg, 2)` and
takes its view again, then asks each run's `_offset()` and each nested
struct where its sub-view starts; Rust sets drivers through the `Mut`
view in a scope of its own and asks runs only, a nested start being
the kind it declines (its view's slice is private). Each calls only what
its emitted code has, asked of the header or module text, and a driver
whose setter takes more than the value -- Rust's takes the `Dirty` its
write marks, under a checksum (ogg's `segment_count`) -- leaves the
struct to the other languages. Over the corpus: C 37 structs, Python
31, C++ 21, Rust 19; every corpus suite passes in all four, and the
test breaks `more`'s offset in each language's accessor and requires
that language's check to fail.

### 26.1299 The editor follows a sequence

`situc lsp`'s outline listed structs and enums, and go-to-definition
followed a field to its type -- both written before `sequence` existed
(26.1265), and neither had been taught it. A step's register and a
sequence named inside another led nowhere, in a schema like openmlx4's
with a dozen of them. Now a sequence is in the outline (as a function:
it is a procedure a driver follows), a step leads to its register and a
use to the sequence it names.

### 26.1298 A lock says how long it waits

`poll` has been refused without `max` since 26.1265, because an
unbounded poll is the hang a sequence declares against. `lock` was not,
and is the same loop: it reads a semaphore until it reads 0, and a
holder that died never releases it. Every lock in openmlx4's schema and
in this document already carried `max`; the README's own example did
not. Now a `lock` without `max` is refused, with the same reason. No
schema in the corpus, openmlx4 or fuzznet is touched; the one test
writing an unbounded lock is a refusal of `lock` inside `any`, which is
refused first.

### 26.1297 A trace is checked in a third of the time

openmlx4 runs `situc verify --trace` over a burn of 961,218 register
accesses on every `make check`: 24 s and 314 MB. Profiled, most of it
was work for problems that did not happen -- each access described
every step that did not take it, as source text, and named its own
line, register and value, for a report read only on a fault -- and the
same epsilon closures recomputed per access. The descriptions are now
built only where no configuration takes an access, the closure of one
configuration is memoised (the automaton fixes it), a step compares
field values only once its action agrees, and `Access` has slots.

9.1 s and 268 MB, the output byte-identical on the burn and on the same
burn with 40 accesses deleted at random (8 problems, every text the
same).

### 26.1296 C places a nested struct inside an unbounded parent

26.1293's prefix path asked plain scalars and passed over a nested
struct inside the least extent, so where an unbounded parent puts one
went unchecked in C: http's request and response heads, png's file
signature, wasm's custom section title, matroska's document header,
json's held element and message's header -- seven that C++ and Python
check. The fixed path's `_nested_placement_check` now runs there too,
where the emitter writes a sub-view: a fixed nested struct, or one
`has_computable_extent` can measure. Asking less than that, cbor's
counted heads got checks calling `_view` functions the emitter had not
written, and their suite did not compile. `make test-c` passes; the
new test requires a sub-view one byte off to fail.

The census of 26.1286 now stands at 37 checks C++ runs and C does not,
from 581: covered fields' encodings, which C reaches through the
coverage machinery on purpose, and the fields of pcap and tiff whose
byte order the file's marker decides.

### 26.1295 C enforces an unbounded struct's pins

26.1293 gave an unbounded struct its field checks over the least
extent and not its constraint checks: 19 `must_eq` checks C++ runs --
gzip's magic and method, wasm's magic and version, id3's, rtp's
version, pes's start code -- C did not. `buffer_size` warns that a
constraint check wants the maximum, because cpio's baseline failed over
its minimum; there is no maximum here, and the least extent holds every
pin these structs have. So `_validate_checks` runs over it, the
baseline declining wherever it cannot be built as before. 2491 C checks
over the corpus where there were 2458, `make test-c` passes them, and
the new test requires a `validate` that stops comparing to fail.

### 26.1294 C round-trips a constrained field at the ends of its domain

The rest of 26.1291's round-trip difference: C declined any field with
`must_eq`, `min` or `max`, from gen-checks' first version (80e5dd7f),
because "`must_eq = 1` means 0 and 255 are not values it can take" -- a
test pinned it. The reason is sound and the conclusion did not follow
from it: the values outside the domain are the wrong ones to write, and
the round trip itself -- does the setter land on its own bytes and no
others -- is as much in question for a constrained field as any. C++,
Rust and Python write a value into it; C asked nothing.

C now writes the ends of the field's domain, from `declared_value_bounds`
-- the derivation the `VALUE_MIN`/`VALUE_MAX` macros render -- so `must_eq
= 1` is round-tripped at 1 and nowhere else, and `max = 3` at 0 and 3.
The test that pinned the decline now pins that: 1 is written, 0 and 0xFF
are not. 544 round trips over the corpus where there were 422, and
`make test-c` passes them.

### 26.1293 C checks an unbounded struct's fixed fields

A struct with no fixed or bounded extent was checked in C only through
a synthesised instance (`_instance_checks`), which places its members
once. Where no instance can be built -- a zero byte is no number in
`cbor`'s heads -- nothing of it was checked at all: in `cbor` C ran 15
checks to C++'s 64, and a struct of a `u16`, a `u8` and a run to the
end got one. C++, Rust and Python ask such a struct's fixed fields over
its least extent, which every message of it fills.

C does too now (`_prefix_checks`), beside the instance: the short
buffer below the least extent, and each plain scalar at a fixed offset
inside it -- the claimed bytes, the round trip and the known encoding,
under the conditions a fixed struct's are asked. 2336 C checks over the
corpus where there were 1924, `cbor` 61, and `make test-c` passes them.
The new test breaks a prefix field's byte order and requires the decode
check to fail; before, the struct had no such check.

### 26.1292 C refuses a short buffer for a one-byte struct

The census of 26.1291, by kind: C++, Rust and Python each ran 99
short-buffer checks C did not. Most are one decline: C asked nothing of
a struct one byte long, "so there is no shorter buffer C can declare".
True of the array, not of the message -- `situ_msg_init` takes a length
shorter than its buffer, which is how C++'s check has always made a
zero-byte message. C now declares a byte and gives the message none;
only a struct of no bytes has nothing shorter. 190 checks over the
corpus where there were 152, and `make test-c` passes them. The new test
requires a view that takes no bytes to fail.

The same census found a larger gap, closed in 26.1293: a struct with no
worst case had none of its fields checked in C.

### 26.1291 C round-trips a field that sizes a run

The corpus census of 26.1286, read the other way: C++ and Python
round-tripped fields C did not. Most are C's own policy -- it writes no
boundary value into a field with a constraint -- but one was a decline
that outlived its reason. A field deciding where later members start
was skipped because its setter takes the message and the check's call
did not (26.36, `example/ble`'s `num`); 26.306 taught the same function
to pass `&msg, view` to any invalidating setter, and the early return
above it was never removed. 18 corpus drivers went unchecked in C.

Without it, C emits 327 round trips over the corpus where it emitted
309, and `make test-c` passes them all. The new test round-trips a
driver and requires a setter writing the byte after its own to fail.

### 26.1290 A command register's go bit is not a flag

26.1284's `split-flags-from-settings` counted a trigger as a flag, and
on openmlx4's CR space told `flash_cmd.busy` and `hcr_ctrl.go` to move
into registers of their own. Both are `[rw, on_write = trigger]`: the
go bit of a command register, written in one word with its parameters
-- openmlx4's own sequence is `write flash_cmd [busy = 1, cmd = 0x06]`
-- and moving it out would cost the one transaction that issues the
command. `example/register`'s `start [wo, on_write = trigger]` is the
same. Found reading what the rule says of the one hand-written register
map a consumer keeps, which 26.1284 had not run it on.

The rule now asks only of flags, `w1c`, `w1s`, `w0c` and `w0s` with no
trigger, which a driver clears or sets on their own and the
status-and-control split separates. openmlx4's map gets no suggestion;
`example/register` keeps `error` and the interrupt mask's flags.

### 26.1289 A byte memory's rows do not reach a word-wide register

26.1288's lens, over every row that fires on a register field: three
more are a byte memory's costs with remedies about bytes, false where
the bus moves the word whole. `straddling-bit-field` ("reorder the
fields so this one fits inside a byte"), `unaligned-multi-byte-scalar`
("land this field on its natural boundary") and `odd-width-scalar`
("widen to 8, 16, 32 or 64 bits"): on a 32-bit bus a field crossing a
byte, a `u24` at byte 1 and a `u24` itself cost exactly what any field
narrower than the access costs, which `register-partial-word` says.

Each now declines where a register's `access_width` is past a byte
(`_word_register`, which `register-bit-field` asks too). All three set
only `atomic := NonAtomic`, which `register-partial-word` sets for the
same fields, so no value moves: the maps of `example/register`,
openmlx4's CR space and the two imported vendor devices -- 2430
registers -- are byte-identical. On those five schemas a register field
is now blamed by register rows only, and `non-native-endian-scalar`,
whose remedy (the by-value getter) is true of every register.

### 26.1288 A bit field in a word-wide register is offered no byte

`bit-field`'s remedy is to widen the field to a whole number of bytes
"to regain atomic access". Where the bus reaches a register 32 bits at
a time it has no byte write, so the promise is false -- 26.1267 found
it in `advise` on every field of an imported STM32F103 and took it out
there, and `situc explain` still printed it three times over, for
`repr`, `atomic` and `align`, on every bit field of every such register.
Found asking what `explain` says of a `w1c` flag under `no_rmw`.

`register-bit-field` is that field: the same three effects, so no
capability value moves -- the map and the document of `example/register`
and of openmlx4's CR space are byte-identical -- and the register's
remedy, a field the width of the bus access. Its effect texts name the
bus word rather than a containing byte. A bus that reaches a register a
byte at a time does write a byte alone, and keeps `bit-field`. Removing
the row and adding the alignment to `register-partial-word` was tried
first and moved real values: a `u24` at byte 1 lost `Aligned(1)`, and a
bit at bit 0 gained `Aligned(8)`.

### 26.1287 A register's contract with a driver is in the wire signature

The wire signature (19.3) is what a deployed peer relies on, checked so
that a break is a red diff when the schema is edited. For a register it
stated the fields' bits and nothing a driver relies on: moving the
register, turning a `w1c` flag `rw`, dropping a trigger or changing the
reset value passed `wire --check`. openmlx4 commits `crspace.situ.wire`
and changed `hcr_out_param_h`/`_l` from `ro` to `rw` the day this was
found; the contract could not show it.

A register's struct line now carries `register @ADDR width= access_width=`,
`reset=` and `no_rmw`, and each field's line `access=`, `on_read=` and
`on_write=`. The facts are interpretation (the bits are where they were
and a write does something else), and any change to the struct line is
breaking: a driver built against the old map reaches or expects
something else.

No version bump. 0041 says new facts on existing lines need none, and a
bump would have made every committed signature stale in every consumer,
fuzznet's included, for a change that touches registers only. A struct
whose old line states no `register` is read as written before the
facts, and they are dropped from the new side before comparing, so a
regenerated `example/register` reports "The wire contract is
unchanged". The test pins the old renderer's output for a register,
literally, and requires it to compare clean; openmlx4 regenerates
`crspace.situ.wire` once.

### 26.1286 An enum field's encoding is checked in every language

26.1285's lens -- a check one language omits fails nothing in the
others -- run over the corpus's message checks, C's names against each
language's. Most differences are declines each backend states (Rust's
nested start, the framing reader), but two were not stated anywhere:

- C++, Rust and Python skipped "a field decodes a known encoding" for
  every enum-typed field, 169 across the corpus, with no reason given.
  C checks one: an enum field read in the wrong byte order is the same
  fault as an integer's. C++'s cast and Python's `IntEnum` take the
  number as they are; Rust reads the field's `_bits` getter.
- Rust also skipped "a field occupies its claimed bytes" for an enum
  field, 38 more, with a reason: its typed getter answers `Option`,
  which reads a zero byte and 0xFF alike as `None`. True, and the
  `_bits` getter that sees both was two months older than the decline.
  The check reads `_bits` now.

The corpus suites pass in all three (290 runs). The new test breaks an
enum field's byte order in each language's accessor and requires the
decode check to fail; against the old generators it fails for want of
the check.

### 26.1285 Every language checks a register what C checks it for

Run over openmlx4's `crspace.situ`, the one hand-written register map a
consumer keeps, the generated register checks passed in all four
languages -- 46 in C, 44 in the other three. `flash_cmd.busy` and
`hcr_ctrl.go` are `[rw, on_write = trigger]`: assigned and triggering.
C checked their builder and getter and their trigger; the shared
`register_checks` took the trigger branch and its `elif` never reached
the compose, so C++, Rust and Python left `with_busy` unchecked. A check
one language omits fails nothing in the others, which is why every
suite was green.

A field the caller assigns now gets its compose check whatever writing
it also does, and all four run 46 over `crspace.situ`.
`test_every_language_checks_what_c_checks` holds the class rather than
the instance: over a register with every access mode, a trigger on an
`rw` field and on a `wo` one, an enum, each reserved policy and a
register past the check ceiling, the three languages' check names must
equal C's. Without the change it names the missing check.

### 26.1284 Design advice for a register map

`situc advise` had no rule for a register: what it knows about one came
in 26.1270-26.1282 as generated code and comments, which a register map
still being designed -- an FPGA's, an ASIC's -- could avoid needing.
Two rules, from faults this run met:

- `split-flags-from-settings`: a register that cannot be read freely
  (`no_rmw`, or a field whose read does something) holding a field
  written to act and one the action must keep. Every clear, set or
  trigger writes the kept fields 0 (26.1270); the flags want a register
  of their own, the status-and-control split register guidelines give.
- `act-on-a-one`: a `w0c` or `w0s` field. A whole word composed from 0
  acts on it; `QUIET` (26.1282) is the start that does not, but each
  caller must know to use it, and with `w1c`/`w1s` 0 is that word.

Neither fires once on the 2430 registers of the two imported vendor
devices, which import as `rw` and `ro`, so a fixed device gets no noise
from them; `example/register` gets both. Each rule's advice is taken in
a test and its yield measured: split, the clear writes no field as 0;
`w1c`, the quiet word is 0.

### 26.1283 The register checks run at a device's scale, in every language

26.1276 ran the C++, Rust and Python register checks over two small
schemas. Run over the two vendor devices 26.1266 imports -- the
STM32F103 (7898 checks) and the nRF52 (6966) -- C, C++, Rust and
Python each compiled under their strict flags and passed every check,
with 26.1277-26.1282 in, except one: Rust's for the STM32F103 did not
compile. The checks' crate root declares the schema's module by its
file name, `mod STM32F103xx;`, and rustc's `non_snake_case` lint
refuses it under `-D warnings`; a device's SVD names it in capitals.

The name is the caller's, so the lint is allowed on that one line
(`rust.emit.schema_module`), for the checks, vectors and fuzz harnesses
alike, which shared the line. `test_rust_under_a_device_name` compiles a
capitalised one, and fails without it.

### 26.1282 A register has a quiet word to compose from

Where reading a register is not free, every action writes its `rw`
siblings as 0 and says to compose the whole word and write it once;
`propagate`'s `register-rmw-unsafe` remedy says the same. Composed from
0, that word clears every `w0c` flag, sets every `w0s` one and drives
each `[must_be_one]` run low -- the fault of 26.1270 and 26.1278, moved
from the generated action into the caller's whole-word write, on the
path situ recommends.

Each register where it is not 0 gets the word to compose from: every
write-to-act field at the value that leaves it alone and every
must-be-one run as ones, the rest 0 -- `register_action.action`'s
written ones with no target. `PREFIX_REG_QUIET` in C, `quiet` on the
register class in C++ (beside `reset`; the fields are on its word),
`QUIET` in Rust and Python. The action's comment names it. The name is
new: `unchanged()` (26.1271) is a read word made safe, this is a word
from nothing. Pinned by hand for `en [rw]`, `err [w1c]`, `arm [w0c]`,
`lock [w0s]`, a trigger and a must-be-one run at bits 5..6: 0x6c.

### 26.1281 A trace holds each word to its reserved bits

`situc verify --trace` held each access to its register's access mode
(26.1274) and not the word moved to the register's reserved runs. A
driver writing a 1 into a must-be-zero run is the fault `validate`
(26.1280) exists to catch in the driver, and the trace shows it
without one. Now a write or a read whose reserved bits are not at their
policy is a problem, once per register and direction at its first line
with a count, as 26.1274's are; a write is the driver's fault, a read
the device's or the schema's. A `[preserve]` or `[unknown]` run holds
anything, so openmlx4's traces, all `[preserve]`, are unchanged.

### 26.1280 A register word is validated against its reserved bits

Section 8.8 says a `[must_be_zero]` or `[must_be_one]` run is validated,
open question 5 says a register's reserved run "is checked by the
generated validator", and README said the same. For a message it is;
for a register no backend generated anything -- a reserved run got a
comment saying it had no accessor. A driver reading a register from a
bus with no device on it, all ones, had nothing to refuse the word
with. Found asking what 26.1278 and 26.1279 asked: what else reads or
writes a reserved run.

Each register with a run that has a policy gets `validate`: C's
`PREFIX_REG_validate(word)` and C++'s static `validate(word)` return the
constraint error where the masked word is not the policy's ones, Rust's
associated `validate(word) -> Result<()>` gives `Error::Constraint`,
and Python's static `validate(word)` raises `ConstraintError`. It sits
on the register rather than the word, where a field named `validate`
would collide; a register whose runs all `[preserve]` -- every SVD
import -- or that has none gets nothing. `layout.reserved_policy` is
the one predicate the reset check, the actions and this ask.

`gen-checks` checks it in all four languages: the word at the policy
passes, and a word per run, that run's lowest bit flipped, is refused
-- one flipped bit alone passed a validate that skipped the must-be-zero
run, which the first version of the check did. Each language's suite
fails when validate holds only the must-be-one bits.

### 26.1279 A reset value holds the reserved bits to their policy

`reset = N` (26.1268) and a reserved run's policy are two statements
about the same bits, and nothing compared them: `reset = 0xf0` over a
`[must_be_one]` run at bits 2..3 and a `[must_be_zero]` run above it
was accepted, and every backend published the constant. A simulator
starting from it, or a driver checking a register after reset, believes
one statement and the hardware the other. Found beside 26.1278, asking
what else writes a reserved run.

The solver now refuses a reset value that does not hold a run at its
policy -- ones under `[must_be_one]`, zeros under `[must_be_zero]` or
no policy (section 8.8's default) -- naming the bits and pointing at the
run. `[preserve]` and `[unknown]` hold anything, and `import-svd`
writes every gap `[preserve]`, so no imported device is refused. The
corpus, openmlx4's and fuzznet's schemas declare no register reset
that it touches.

### 26.1278 An action writes a must-be-one run as ones

26.1270 wrote each sibling of a clear, set, trigger or update at the
value that leaves it alone, and a `reserved` run at 0 unless it was
`[preserve]`. A run declared `[must_be_one]` -- the datasheet's
"reserved, write as 1" -- was written as zeros by every action in all
four languages, and Python's `unchanged()` made a read word unsafe the
same way. The generated checks of 26.1276-26.1277 agreed with it, since
they derive their expectation from the same `register_action`: four
backends and their checks agreeing on wrong. Found walking the lens of
26.1277 (a generated function with no check) over a register's
reserved runs.

The run's bits now go into the written word's ones. The test pins the
words by hand from the schema -- `en [rw]`, `err [w1c]`, two must-be-one
bits, the rest must-be-zero: clearing `err` from all ones writes 0xF,
updating `en` to 0 writes 0xC -- and runs C's functions and Python's
words against them; before the fix they gave 0x3 and 0x0.

### 26.1277 An update is checked to leave a pending flag alone

26.1276 checked each field's compose and each action, in four
languages, and not `update_x` (26.1271) -- the one function whose whole
reason is a fault the obvious spelling makes: `write(with_x(read()))`
writes each pending `w1c` flag back as the 1 that clears it. A
regression to that spelling would have passed every generated check.

`register_checks` now gives an `update` record for each `[rw]` field
that has one: from a register reading all ones -- every flag pending --
assigning the field 0 must leave its bits clear and every other field
at the value that leaves it alone, which is `update`'s derivation on
the bus and `unchanged()` then `with_x(0)` in Python's word. C, C++
and Rust call `update_x`; a register whose reads are not free has none,
and gets no check. The kind's line in `CHECK_KINDS` names it.

`test_register_checks_in_every_language` breaks each language's update
into the read-modify-write that keeps every bit, and requires the suite
to fail at that check; `test_an_update_is_checked_to_leave_a_pending_flag`
does the same for C. Expected words were checked by hand: for `en [rw]`,
`err [w1c]`, `arm [w0c]` and preserved bits, 0xfffffffc.

### 26.1276 Register checks in every language

Walking the test-scaffolding aim (section 1: "a fuzz harness and
golden-vector tests per schema", and `gen-checks` beside them) over the
register work of 26.1266-26.1271: C's suite checked a register's
fields and actions, and C++, Rust and Python generated nothing for one
-- "every struct is a register" -- so a driver written in them, over an
imported SVD or openmlx4's CR space, had no scaffolding at all.

`register_action.register_checks` describes them once: for a field the
caller assigns, its builder places `mask << shift` from 0 and its getter
reads `mask` back, and clearing it from all ones touches nothing else;
for a clear, set or trigger, from a register reading all ones, the word
left on the bus -- 26.1270's derivation -- and, for Python, which drives
no bus, the word its method returns. C++, Rust and Python spell them;
past the check ceiling the action runs over a word of its own, as
26.1275's C does. C++ passes values through `decltype` of the getter,
so an enum-typed field needs no cast of its own. The kind joins
`CHECK_KINDS`, the tenth, and each backend's preamble counts it.

`test_register_checks_in_every_language` runs each language's suite
over a register at 0x10 and one at 0x40001004 -- passing as generated,
and failing where the near register's clear is made to keep nothing.
`example/register` gets 9 checks in each, the SVD test device 20; C++
compiles them under `-Werror -Wconversion -Wold-style-cast`, Rust under
clippy with warnings denied. Two tests pinned the old absence: the
register-only schema's placeholder and "nine kinds", now the register's
checks and the count the list gives.

### 26.1275 A register check runs at a microcontroller's address

C's generated register checks back an action with `uint8_t
block[address + width]`, the base the accessors add the register's
address to. For a register at 0x40001004 -- every microcontroller's,
and every SVD 26.1266 imports -- that is a gigabyte on the stack, and
the check program died of a segmentation fault before its first check.
Found walking the test-scaffolding aim over the SVD test's device.

Past the check ceiling (`INSTANCE_CEILING`, 64 KiB) the word gets a
buffer of its own and the base sits its address below it, through
`uintptr_t` -- the API's own model, in which a caller on the device
passes 0 and the accessor adds the address. The device's 20 checks pass;
from the old generator they segfaulted. `test_a_register_at_a_
microcontroller_address_is_checked` runs one, and a clear corrupted to
write nothing must fail it.

### 26.1274 A trace is held to the registers' access modes

Writing the HCR sequence for openmlx4's `config query` trace, a step
`write hcr_out_param_h` was refused -- its schema declares the register
`ro` -- while the trace wrote it before every one of 142 commands. One
of the two is wrong, the schema or the writes, and that is openmlx4's to
say (asked, its inbox 20261206T1737Z). But it took writing a sequence
to see it, and the trace alone carries the evidence.

So `situc verify <schema> --trace <file>` now holds every access to a
placed register to that register's access mode, whether or not the
schema declares a sequence: a write to a register none of whose fields
takes one, a read of one none of whose fields returns one. Each
register and direction is one problem at its first line, with how many
more; accesses to addresses no register is placed at are counted on
stderr and not judged. Over openmlx4's own crspace.situ, unchanged: its
`config query` trace reports the two HCR output registers, 142 writes
each, and its `query` and burn traces report nothing. A sequence is no
longer needed for the command to run, only a register.

### 26.1273 A read held to a value, and a slice of a field

The third of openmlx4's asks (inbox 20261206T1541Z, (c)): the flash's
own protocol over the gateway's transactions -- every program or erase
behind a WREN, continuations only while the transaction before held CS,
RDSR repeated until the flash's WIP bit clears. The commands were
already values a `write` step could hold (`[cmd = 0x06]`); the end of
the RDSR loop was not, being a value READ, and one bit of a 32-bit data
register.

A `read` step takes field values now and matches only a read carrying
them, and a field value may name a slice, the datasheet's way:
`read flash_data0 [data[24] = 0]`, or `[data[31:24] = 0]`. Well-formed
asks that the slice lies in the field, high bit first, and that the
value fits it; a `read` of a field no read returns is refused as a
`poll` of one was. So `repeat { rdsr_busy; } rdsr_done;` ends on the
status read, as openmlx4's driver does.

With a dozen sequences over openmlx4's crspace.situ (a scratch copy:
`wren`, `program` and `read_flash` with their held-CS continuations,
`erase`, `rdsr_busy`, `rdsr_done`, `jedec`, under `flash`), its real
query trace passes in 32 locks and its burn in 399, 28 seconds. Each of
three faults put into the burn is one problem at its line: a WREN
removed before a program, the last status read still busy at the
unlock, an RDSR turned into a READ. The trace's own counts agree with
the order before any checking: 4334 WRENs, 4081 programs and 253
erases, 8668 status reads. In the tree the test holds a status loop over
the small gateway; reads ignoring their values failed it.

### 26.1272 A transaction repeats under one lock

openmlx4 held 26.1265's `gateway_read` to the traces its simulated card
now writes (its 3490e54, `OMLX4_SIMCARD_TRACE`) and it fitted neither
command (inbox 20261206T1541Z): `query` takes the lock per transaction
and the transactions differ -- a JEDEC read writes no address, a read
takes one data dword or four -- and a burn holds the lock across about
15,900 accesses, writing the data registers before the address. One
flat sequence per lock describes none of it; it asked for a transaction
as a unit and repetition inside a lock, in that order.

A sequence's items now include `any { ... }` -- single reads and writes,
each at most once, in any order, all optional -- `repeat { ... }`, zero
or more times, `either { ... } or { ... }`, and another sequence's name,
its items inlined there. A sequence no other names is a root the trace
is split into; one naming itself, directly or through others, is
refused with the path, as is a lock or a poll inside `any`.

The checker is an automaton per root (`situc/sequence.py`, Thompson's
construction): a configuration is a node with a count for a lock's or
a poll's run, or the set of an `any`'s accesses taken. An instance goes
on while some configuration takes the next governed access and ends --
counted -- when none does and one could stop, so a `repeat` inside a
lock runs to the `unlock`. A problem names every step that could have
come next ("expected write flash_cmd [busy = 1] or unlock semap63"),
and the accesses after it until a sequence can start again are counted
under it rather than reported one by one -- a fault inside a burn's
lock reported each of 7525 accesses after it before that.

Measured on openmlx4's crspace.situ (a scratch copy) with

    sequence gateway_tx {
        any { write flash_data0; write flash_data1; write flash_data2;
              write flash_data3; write flash_addr; }
        write flash_cmd [busy = 1];
        poll  flash_cmd [busy = 0] max 5000;
        any { read flash_data0; read flash_data1; read flash_data2;
              read flash_data3; }
    }
    sequence flash { lock semap63 max 5000; repeat { gateway_tx; }
                     unlock semap63; }

its real `query` trace passes in 32 locked regions and its burn, 965,247
accesses, in 399 -- the count openmlx4 measured -- in 18 seconds. With
the read that saw BUSY clear removed half-way through the burn, or an
unlock removed, each is one problem at its own line. The test drives the
same shapes over a small gateway; making `repeat` take its body at most
once failed three of them.

### 26.1271 An update assigns one field and clears no flag

26.1270 fixed the operations situ generates; the read-modify-write a
caller spells from them had the same fault. `write(with_en(read(), 0))`
writes every pending `w1c` flag back as the 1 it read, which clears it
-- the lost interrupt every driver writer meets once. A field whose
`mutate` is `InPlaceFixed` was promised an in-place write and given only
`with_`, so that spelling was the only one there was.

An `rw` field now gets `update_x(value)` in C, C++ and Rust: read, each
write-to-act field at the value that leaves it alone, assign, write --
`register_action.update`, the derivation 26.1270 wrote. None where
reading is not free (`no_rmw`, a field whose read acts: the field is
`RewriteRequired` there and the header already says to compose the
word) or where a write-only sibling would be written with what no read
returns. Python drives no bus and gets `word.unchanged()`, the word as
read made safe to write back, so `unchanged().with_en(0)` is the same
word.

From a register reading all ones, `update_en(0)` leaves `fffffff8` in
all four languages -- worked out by hand: `en` 0, both `w1c` flags 0, the
`w0c` one 1, the reserved bits kept. Made into a plain read-modify-write
it leaves `fffffffe`, both flags cleared, and the test fails. The
STM32F103 import, every `rw` field now with an update, compiles in C
and C++ under `-Wconversion` and in Rust with no warning of its own.

### 26.1270 Clearing a flag leaves the rest of the register alone

Every backend's `w1c` clear wrote the one bit and zero everywhere else
-- "which leaves neighbouring w1c fields alone" -- and the bus writes
the whole word, so in a register holding an `rw` enable beside an error
flag, clearing the flag switched the device off. C's `w0c` clear wrote
ones everywhere else, clearing every `w1c` flag beside it, and its
trigger zeroed its neighbours, which its comment called "the only word
that can be composed without reading first". C++ and Rust had only the
`w1c` clear and the trigger; Python had none. Found walking section 15's
own rule -- "an API should not make the dangerous thing the default
spelling" (decision 0015) -- against the generated code of a register
mixing the modes, as an imported SVD does on every page.

`situc/codegen/register_action.py` derives the word once for every
backend. Each sibling takes the value that leaves it alone: 0 for
`w1c`/`w1s` and a trigger, 1 for `w0c`/`w0s`, anything for `ro`, `rc`,
`rs` and `rsvd`; an `rw` field and a `[preserve]` run need what they
hold, so the action reads first where reading is free -- no `no_rmw`,
no field whose read does something. Where it is not free the action
still exists, since a `w1c` field has no `with_` to compose with, and
its comment names the fields it writes 0 to and says to compose the
word instead. C has `clear`/`set` for all four modes and the trigger;
C++ and Rust gain `set` and the `w0` forms; Python gains them as word
methods, carrying the caller's word as a read would be.

`test_an_action_leaves_its_neighbours_alone` asks all four languages,
from a register reading all ones, for words worked out by hand from
the modes -- not from the shared derivation: free-read `0xFFFFFFFB`
for clearing `err` (enable and reserved kept, `irq` 0, the `w0c` flag
1), `0x0000000A` under `no_rmw`. Against the old emitters all seven
failed. The generated C checks start from all ones too and expect the
derived word; renamed `..._leaves_the_others`, since "writes the bit"
and "writes only itself" described the fault.

### 26.1269 A schema's registers as an SVD file

The other half of 26.1266. A peripheral designed in situ -- an FPGA's
soft register file, a device model -- has no SVD, and an SVD is what a
debugger's register view, an IDE and a Rust PAC generator read. `situc
gen-svd schema.situ [--out DIR]` writes one: each `namespace` a
peripheral based at its lowest register, registers outside any one a
peripheral named after the schema, in the schema's order; each field at
its bits with SVD's spelling of its mode, side effects as
`modifiedWriteValues` and `readAction`, an enum's arms as enumerated
values, a `reset` as `resetValue` under a full mask. A FIFO's
`on_read = pop` is `readAction modify`, which SVD defines as "modified
in some way after a read": true, and less than situ says, so importing
it back reports the loss. What SVD has no word for -- `on_write =
trigger`, a `rsvd` field, a register with no address -- is named on
stderr; a schema with no addressed register is refused, an SVD with no
peripheral not being one, so the CLI sweep excuses the command and the
SVD test runs it.

Import and export are inverse over what both say: ST's STM32F103 and
Nordic's nRF52, imported, exported and imported again, give the same
schema line for line, comments apart (SVD's descriptions do not survive
a schema). The STM32 first differed in order only: ST lists BKP's data
registers out of address order and the exporter sorted them; it keeps
the schema's order now. Both exports, `example/register`'s and the test
device's validate against ARM's `CMSIS-SVD.xsd` (fetched, not vendored)
with xmllint, which refused an export with one access value misspelt.
`test_an_export_reads_back_as_the_schema_it_came_from` holds the round
trip over a device using every mapping; dropping `modifiedWriteValues`
from the export fails it.

### 26.1268 A register says what it holds after reset

SVD and SystemRDL give every register a reset value, and situ had no
word for it, so the importer of 26.1266 dropped 722 of them from the
STM32F103 -- and a driver checking a register after reset, or a
simulator like openmlx4's starting one, had to restate a number the
datasheet gives. `reset = N;` is a register setting beside `width`, and
a `register_block` may set it for the registers it holds. Absent is not
zero: a register that does not say has no reset value anywhere. It
reaches each backend beside the address -- `PREFIX_REG_RESET` in C,
`reset` on the register class in C++ (the fields' accessors are on its
`word`, so a field named `reset` does not collide; CAN_MCR has one),
`RESET` in Rust and Python -- and the document's register note. A value
wider than the register is refused.

The importer takes `resetValue` as SVD inherits it (register, then
peripheral, then device), and only under a `resetMask` covering every
bit; a partial mask leaves bits undefined, which is reported and no
value written. ST writes some values as unprefixed digits, which CMSIS
reads as decimal and `int(text, 0)` refused on their leading zeros.
RCC_CR imports as 0x83, the reference manual's 0x0000_XX83 with the
calibration bits ST's file gives as zero; CAN_MCR imports as 0, which
is what ST's file says and not the manual's 0x00010002 -- the importer
is faithful to the file, and the file is the vendor's.

### 26.1267 A register the bus writes by the word is not offered a byte

`situc advise` over the STM32F103 that 26.1266 imported gave 465
suggestions, every one `widen-bit-field`: give a bit field a whole
byte, yielding "an atomic write, a byte address". For a register with
`access_width = 32` that is false -- the bus offers no byte write, so a
byte-wide field is still written by a read-modify-write of the word --
and `example/register`'s own `ctrl_reg` had the same four. The rule
skips a register reached by transactions wider than a byte now; one the
bus reaches a byte at a time keeps it, true there. The remedy that holds
for the wide ones is the one the `in_place` blame already gives, a
narrower `access_width` where the bus allows one. Found by running every
command over the imported schema, which no corpus schema had the size
or the shape to ask.

### 26.1266 A CMSIS-SVD file imports as registers

Section 3 says situ does what SystemRDL and SVD do, and nothing took an
SVD in: a microcontroller's registers arrive as one, from every ARM
vendor, and the claim was one a user could not act on. `situc
import-svd device.svd -o device.situ` writes a `target mmio` schema:
each peripheral a `namespace`, each register at its absolute address
with its width, each field at its bits, each enumerated value set an
`enum` (`<register>_<field>_values`, since the field's own name is
already an accessor's). The vocabulary maps nearly one to one, situ's
access modes having come from SVD (15.2): `read-only`, `write-only`,
`read-write`, `writeOnce` to `ro`, `wo`, `rw`, `wo_once`;
`modifiedWriteValues` `oneToClear` and the rest to `w1c`, `w1s`,
`w0c`, `w0s`; `readAction` `clear` or `set` to `rc` or `rs` on a
read-only field and `on_read = clear` or `set` otherwise -- the last the
test-and-set of 26.1258. `dim` arrays of registers, clusters and
fields expand; a derived peripheral takes its parent's registers at its
own base; bits no field claims are `reserved ... [preserve]`. Names are
lower-cased, and one a backend cannot spell -- the compiler's own
keyword lists, C, C++, Rust and Python -- gains a `_`.

What has no expression is the fidelity report, as `import-proto` keeps
one: a toggle or modify write, a modify read action, an enumerated value
with don't-care bits, overlapping fields, a register wider than 64 bits.
Each is named as the SVD spells it and the command refuses to write
unless `--accept-lossy`; the schema written is parsed and resolved
before the command reports success.

Measured on two vendor files, which stay out of the tree as the
vendors' own: ST's STM32F103 (53 peripherals, 722 registers, imported
in 3 s) and Nordic's nRF52 (65, 1708), both lossless, both built in all
four languages -- C and C++ compiling with `-Wall -Wextra`, Rust with
no warning of its own, Python importing. RCC_CR matched the reference
manual bit for bit. The first nRF52 build exposed names a backend
refuses (an enumerator `public`), an enum named as its field's accessor,
and a Rust camel case broken by an escaped keyword; all three are the
importer's. `test_an_svd_file_imports_as_registers` holds a small device
using every mapping; dropping `oneToClear` or the keyword escape fails
it.

And it found a cost in the compiler: `traverse.messages`, asked per
struct by every backend, derived every `when` in the schema each time,
quadratic in the declarations -- 45 of the nRF52 build's 81 seconds
under cProfile. It keeps each struct's rules for the last schema now,
checked against a copy of the declaration list so a pass changing
`decls` in place rebuilds them. Measured without the profiler, which
inflates small calls, the C build went from 16.7 to 9.0 seconds; the
profiled figures, 81 to 24, are the ones the commit quotes. `build`
parses the schema three times, 1.3 s each, linear and left for now; a
second per-struct scan the profile showed, of `invariants()` in the
solver, measured as noise once the profiler was off and was not kept.

### 26.1265 A sequence of register accesses, held to a trace

A register says what its bits mean; nothing said in what order a driver
may touch them, and that order is what keeps openmlx4's card from being
bricked (its inbox 20261205T1938Z): take the flash semaphore, write the
gateway address, write the command with BUSY, poll BUSY clear within a
bound, read the data, release. A `sequence` in a `target mmio` schema
declares it:

    sequence gateway_read {
        lock   semap63 max 5000;          // read until it reads 0
        write  flash_addr;
        write  flash_cmd [busy = 1, read_op = 1];
        poll   flash_cmd [busy = 0] max 5000;
        read   flash_data0;
        unlock semap63;                   // write 0
    }

and `situc verify <schema> --trace <file>` holds a trace to it -- one
access a line, `R|W <address> <value>` in hex, recorded by the
consumer's own simulator, so nothing of situ's runs in the consumer
(`situc/sequence.py`). Every register a sequence names is governed: an
access to one outside an instance, or one no live instance can take, is
reported with the step the sequence expected; a poll or a lock past its
bound is reported; the trace ending inside an instance is reported.
Sequences sharing a beginning are followed side by side, the first to
complete being the one performed. Values are the register's as the
program reads them, after 26.1257's byte order, so a field is the bits
the generated accessors read. `wellformed` holds a sequence to the
schema's registers and fields, a `poll` to the fields it waits for and
its bound, and `lock`, `unlock` and `read` to no field values.

`test_a_trace_holds_to_its_sequence` drives a gateway shaped as
openmlx4's through a good trace, twice with an unrelated register
between, and through five faults -- a command with no lock held, data
read before BUSY clears, a poll past its bound, a command without BUSY,
a release forgotten -- each named at its line; making `poll` take any
read failed five of the eight. Over openmlx4's own `crspace.situ` with a
gateway sequence added, a correct ten-access trace passes and reading
the data before BUSY clears is reported.

Every command that reads a schema takes the declaration: `dump-ast`,
and the source writer `situc dump-ast --format source` and the tests'
round trips use, raised on it when it landed, and `situc doc` left it
out. `doc` lists each sequence's steps under *Access sequences*, each
with its register's address and what the access does; a sequence in a
`namespace` names that namespace's registers. Found by asking every
command rather than the one the change was for.

And a step the hardware cannot take is refused when the schema is
read, not left for a trace to never match: a value its field cannot
hold (`busy = 2` on one bit: the poll never ends), a write to a field a
write does not reach (`ro`, `rc`, `rs`), a poll of one a read does not
return (`wo`), a register offering no access of the step's kind, and a
`lock` on a register with no test-and-set field -- reading 0 from a
plain register takes nothing, so the "lock" would protect nothing.
Removing the two checks failed the three cases that ask them.

Not done: time. A bound is in accesses; whether a trace carries
timestamps, for the semaphore's ~5 s and RDSR's 1.5 s, is openmlx4's
answer to give (asked, 20261206T0039Z). Nor does situ generate the
sequence as driver code: openmlx4 builds with no tools, and the
declaration is what a trace is checked against.

### 26.1264 The item writer writes an extended part

26.1262 left CoAP's options without the item writer of 26.1255: a part
read on from after the tag had no inverse. It has one, derived as the
tag's encoder is, from what the reader does. A value the part's bits
hold that is no extension's label goes in the tag; any other goes as
the first extension, in declaration order, whose range holds it -- its
label in the tag, the value less the bias in the bytes after it, which
is exactly what the reader adds back; a value no range holds is refused.
So CoAP's delta 13 is `D?` then `00`, 285 is `E?` then `00 10`, and a
16-byte Uri-Host is `3D 03` then the bytes, as RFC 7252 3.1 spells
them; all four backends write it, and a region whose extended part is
not a run of the tag's bits still gets no writer.

The test writes each extension at the low end of its range and above
it, and past every range, in C, reads each back with `_read`, and holds
C++, Rust and Python to C's bytes. Building it found the test's refused
cases passing for a reason that was not theirs: each was handed an
empty value, so where a part sizes the value -- CoAP's `length` -- the
writer refused the length, never the part. They take the good case's
value now, wrong in the one part, and widening the writer's range check
fails them.

### 26.1263 What a newcomer meets first

Before the holder announces situ, claude-guidelines cloned it fresh on
stock Debian trixie and Ubuntu 24.04 with git, make, gcc and python3, and
followed the README (inbox 20261205T2358Z). `make` and every Quickstart
command worked on both; six things did not:

- the Quickstart cloned `<this repository>`: it names the URL now;
- `~/src/fmake/fmake` and a `../fmake` link were the holder's own
  layout: fmake is linked by its URL and run from a clone beside this one,
  and the Quickstart no longer runs it at all;
- `make test` needs pytest, which nothing said: it does now, beside
  "situc needs nothing beyond Python";
- with gcc and no g++, tests FAILED on `FileNotFoundError: 'g++'`,
  though the README said a missing toolchain skips. `test/unit/conftest.py`
  holds that for every test at once: a test stopping on the operating
  system reporting a named tool (compilers, rustc, lua, doxygen, tshark,
  qemu and the rest) that is in fact absent is a skip naming it. Checked
  by running a g++ test with g++ off PATH: skipped with the hook, failed
  without it;
- `make test` was called "the fast one"; the fresh clone reached 2% in
  fifteen minutes. The README says so and gives two slices: the front end
  in seconds, `-k udp` (every backend over one schema) in about two
  minutes;
- `advise` printed a warning the README's excerpt did not show: the
  excerpt now says that `example/http`'s own `assert` warns on stderr
  first, and why.

claude-guidelines will add a `CITATION.cff`, a v1.0 tag and release and a
Software Heritage snapshot at the holder's word, after these land.

And `make test` runs the Python suite in `TEST_SHARDS` pieces (8), every
Nth test file each, so `make -j8 -Otarget test` runs them at once as the
gate here does, in about an hour where one pytest takes many; a plain
`make test` runs the same pieces one after another.

### 26.1262 A tag part may be read on from the bytes after the tag

CoAP's option header is one byte, a delta and a length nibble, and a
nibble of 13 or 14 says the real value is in one or two bytes after it,
biased by 13 or 269 -- the delta's extension first, then the length's
(RFC 7252 section 3.1). `example/coap` refused both, so no option of 13
bytes or more was readable, nor one whose number jumps by 13 or more: a
long Uri-Host or Uri-Path, Size1, Proxy-Uri.

`tag_extend` states it, in `value_size`'s dispatch shape:

    tag_extend = {
        delta  = switch (delta)  { case 13: u8 + 13, case 14: u16 + 269 },
        length = switch (length) { case 13: u8 + 13, case 14: u16 + 269 },
    },

Each extension extends a decoded part, once, from a whole-byte unsigned
scalar read in the region's order, in declaration order, each from where
the last left off; the bytes are the item's header, and the value starts
after them. Carried values (CoAP's option number) sum the extended
parts. `escape` now catches a nibble of 15 alone, which the RFC makes a
format error; `long_host` (a 16-byte Uri-Host) and `size1` (option 60)
are the vectors.

The four backends read it alike. C and C++ extend the parts they already
store on the item; Rust and Python, which compute a part from the tag
wherever it is used, take the parts as locals first where a region
extends any -- a region without one generates exactly what it did. The
dissector reads it, and tshark's own CoAP dissector agrees on every
vector's option lengths, rebuilt from its nibble and extension fields.
`situc wire` states each extension, and `--check` calls the escape
change breaking, which it is: an old reader refuses what a new sender
writes.

The walkers read it too, which took the image a step it had avoided.
Every `tlv` program was compiled over the tag, the parts inlined as
their expressions -- and an extended part is no function of the tag. So
a region that extends a part now carries each decoded part's program
(`image_tlv_part`, section 37) and its extensions (`image_tlv_extend`,
section 38), both ancillary, and its selector, sizes and identity are
compiled over `PART k`, a new opcode reading the item's k-th decoded
part. Both walkers decode the parts, apply the extensions in order --
once a part, compared with the value the tag gave -- and run the
programs over them; a walker without the sections meets `PART` and
declines, as for any instruction it lacks. Before that step the packer
declined the region and the Python walker reported an empty payload
behind it, until a run it cannot place became no line rather than the
empty answer a refusal is.

The item writer of 26.1255 writes extensions too (26.1264). CoAP's
builder takes its options as bytes, and a `0xF0` options byte -- a
nibble of 15 -- is the refused case there where `0xD0` was.

### 26.1261 A `tlv` region may say which tag ends it

CoAP closes its options with `0xFF`, the payload marker, after which the
rest of the message is the payload (RFC 7252 section 3). situ could not
say so: a region reached the end of its frame, `example/coap` refused
the marker, and no CoAP message carrying a payload -- most responses --
could be read. `end = 0xFF` on a `tlv` region names the raw tag that
ends it where an item would start; the tag's bytes are the region's own
last, and a member may follow it (26.1260 refuses one otherwise).
`example/coap` now ends its options so and reads `u8 payload[remaining]`
after them; `content_payload` is the vector.

The six readers agree on it. The four backends' item read stops at the
end tag as at the region's end, `_whole` accepts a walk stopping there,
`end_len` says whether the bytes at an offset are the tag, and `_len`
measures the region through it -- which is what the offset chain asks
for the member after it. A walk stopping anywhere else reaches the
frame's end, leaving that member empty, and `_whole` reports the region.
The packed image carries the tag in the region's row (bit 4 of its
flags, eight bytes after the identity program; the row is 28 bytes),
and both walkers stop at it and measure the region the same way; an
image written before reads no end tag. `situc wire` states it
(`options tlv end: 0xff`), and `--check` calls adding one compatible.
The dissector stops after the tag and, like every reader, shows nothing
after a region a malformed item cut short; tshark's own CoAP dissector
reads the new vector's option as it does. The builders take such a
region as encoded bytes wherever it sits: the caller's bytes end with
the tag where something follows, and options followed by a payload with
no marker are refused, the payload being read as options.

The extended option header, the other half of CoAP's gap, is 26.1262.

### 26.1260 Nothing may follow a `tlv` region that reaches the frame's end

A `tlv` region's items are whatever the message holds, so its extent is
unbounded -- and every backend's offset chain counted it as no bytes.
`u8 payload[remaining]` after `opts` was placed one byte in, on top of
the items, and the schema was accepted. No schema in the corpus,
openmlx4 or fuzznet has the shape; it was found measuring what CoAP's
payload marker would need. Such a member is refused now, naming the
region; a region that is its struct's last member, or the whole of an
arm a sized variant bounds, is what every reader measures. A region that
states where it ends (`end`, next) is the way to put something after it.

### 26.1259 A register is drawn as its datasheet draws it

`situc doc` drew a register on the RFC 791 ruler a message is drawn on,
column 0 at the left, and placed a `bit_order lsb_first` field by its
offset from bit 0 -- so bit 0 sat under the column a message's MSB sits
under, and openmlx4's BUSY at bit 30 appeared where a reader of the NV
diagrams in the same document expected bit 1 (inbox 20261205T1938Z).
openmlx4 kept its CR-space schema out of its generated layouts for that
reason. A register is now drawn as every register map draws one: the
top bit at the left, its ruler numbered downwards, and its table giving
`bit 30` and `bits 4..2` where it gave byte-and-bit offsets counted in
whichever order `bit_order` set. Messages are drawn as before.

### 26.1258 A test-and-set semaphore can be spelled

openmlx4 (inbox 20261205T1938Z) could not describe CX3's SEMAP63: a read
returns the old value and takes the lock (0 read means acquired), and a
write of 0 releases it. `[rs]` has no write side, so the release could
not be written; `[rs, w0c]` was refused as "access mode `w0c` is declared
more than once", which it was not -- two different modes reached the
redeclaration check -- and `on_read` offered `clear`, `pop` and `trigger`
but not `set`, although the mode list has both `rc` and `rs`.

SystemRDL keeps the two halves apart (`sw = rw; onread = rset;`), and so
does situ now: `[rw, on_read = set]` is readable and writable, its effect
`EffectOnRead`, and the C API has both `_read` and `_write`. `rs` lowers
to `on_read = set`, where it lowered to `trigger`. Two different modes on
one field are refused as two modes, the note naming the test-and-set
spelling; `on_write = set` is refused for the access mode it would be
(`w1s`, `w0s`).

### 26.1257 A register reads in the byte order its block declares

openmlx4 (inbox 20261205T1938Z, against 428fcc69) described CX3 CR space,
which is big-endian and which its tool reads through `be32toh`, as
`endian big` in a `target mmio` schema -- and the generated header was
byte-identical to `endian little` but for its guard. Every backend
loaded the word natively: BUSY, bit 30 of a register the card presents
as `40 00 00 00`, read 0 on x86, so a poll would have read "done" on its
first try, and a command composed with BUSY landed as `01 00 00 40`. 15.2
lets a block declare `endian`; nothing read it.

The bus still moves ONE volatile word -- that is the transaction, and
four byte loads would be four -- and the value is put in order after it:
`situ_swap16/32/64` in the C runtime, chosen against `SITU_HOST_BIG` so
the compiler folds the branch, in C and C++; `u32::from_be` and `to_be`
in Rust. `c/mmio.py`'s `byte_order` is the one rule. The field getters
and composers were right all along, being arithmetic on the value. C's
clear and trigger operations wrote through the pointer rather than
`_write`, and C++'s still write through it, each now in order. Python
composes words and moves none, so it has nothing to convert. A `native`
block, and a register a byte wide, are unchanged.

`test_a_register_keeps_its_byte_order` runs openmlx4's bytes through C,
C++ and Rust: BUSY reads 1 and the composed command writes
`40 00 00 01` for `endian big`, and the same bytes read as they always
did for `endian little`. Making the rule answer "native" for every block
failed the three big-endian cases.

### 26.1256 The tamper harness in every language

Holder, 2026-12-05: a test generator that is useful to somebody using
situ in one language only is generated in that language, and C's stays
the one anyone can run. `gen-tamper` was C's alone (26.131), and its
whole job is to call the caller's verifier -- their primitive, their
key, their comparison, written in their language -- so a Rust or Python
user could reach it only through an FFI layer around their own crypto.
`gen-tamper --target cpp|rust|python` now writes `<name>_tamper.hpp`,
`.rs` or `.py` (`situc/codegen/tamper.py`): the same flips, the same two
halves, for the same structs C's covers (those declaring a tag, less one
taking an argument).

One shape differs, in all three: the verifier is handed the message's
bytes rather than a view. A Rust view borrows the buffer the harness is
flipping, so the two cannot coexist, and the verifier builds its own view
as it would over a message off the wire. The geometry -- each tag's
`_covered` span and the tag's own bytes -- is read through a view once,
before the first flip. Python finds the tag's offset in the buffer with
`ctypes`, the generated property returning a slice and nothing else.

`gen-codec-tests` stays C's: a codec a schema names is implemented once,
in C, for every backend (0017) -- C++ links it, Rust calls it over FFI and
Python through ctypes -- so its property tests already test what every
language runs. `gen-derived` has no C++ target,
and needs none: C++ includes the C it derives.

`test_tamper_in_every_language` runs `test_tamper`'s honest verifier and
its two liars in each language, in that language: the liar ignoring the
last covered byte is caught at offset 3, the greedy one at offset 0 by
the fixed layout's "and only those" half -- disabling that half failed
all three. Each tagged corpus schema's harness covers the structs C's
does and compiles under `rustc -D warnings` and the strict C++ flags;
the Python one joins the `mypy --strict` sweep.

### 26.1255 One TLV item is written from its parts, the tag's encoder derived

Holder, 2026-12-05: derive the encoder, and build the writer. Every
region whose item grammar the backends walk now has, in all four, a
function writing ONE item at the start of a caller's buffer -- the tag
composed from the parts `tag_decode` names, the value's extent where its
rule writes one, then the value -- and returning its length:
`situ_proto_message_fields_write(out, cap, field, wire, value, len,
&written)` in C, a static member in C++, an associated function over
`&mut [u8]` in Rust (no allocation, invariant 4), and a static method
returning `bytes` in Python. Items written one after another are a region
the builder already takes as encoded bytes (26.1189), and an unknown item
is copied through by the extent every reader gives it, so a caller can
now rebuild a region with one item changed and the rest byte-identical.

**The encoder is derived, not stated** (`situc/tlv_write.py`). A part
whose expression takes a contiguous run of the tag's bits -- the tag
whole, `tag >> k`, `tag & m`, `(tag >> k) & m` with `m` a low mask -- is
handed to the writer and placed back; any other part (CoAP's `escape`) is
derived: never handed, recomputed from the written tag as the reader
computes it. Two parts reading one bit, no part reading a run, or a bit
no part reads at all get no writer and a comment saying why,
and so does a region whose byte order the message states (an
`endian_marker`): a writer is handed no message to read it from. In the
corpus that is `edges.marked_tag` and `edges.marked_prefix`; every other
walked region -- protobuf, CoAP, QUIC's two, X.509, and two in `edges` --
gets one.

**The reader stays the authority.** Each writer decodes the tag it
composed with the reader's own expressions and refuses (CONSTRAINT) where
a part does not come back: a `wire` of 9 in three bits would otherwise
spill into `field`. The value is held to the rule its selector chooses:
exactly its size for a fixed one, equal to the computed size for CoAP's
`length`, exactly one value for a self-delimiting one, a length its
prefix can state for a prefixed one; an `error` rule refuses. A part
carried from item to item -- CoAP's option number, a running sum -- is
not written: the writer takes the delta, which only the caller, knowing
the item before, can compute.

Rejected: grammar stating the encoder (`tag_encode`), a second statement
of the same bits that can disagree with the first; it stays available
for a format whose decode does not invert. And a writer taking the
identity rather than the parts, which would need the encoder to choose
the other parts -- protobuf's wire type is the caller's choice.

**Is reading not a subset of writing?** (holder, 2026-12-05: why is
`tag_decode` not derived from a `tag_encode`, when writing usually needs
more directives than reading?) In general yes, and the difference is
exactly the choices a reader never has to make: which of several
encodings that read the same to write. For a tag those are three, and
situ answers each from the schema or refuses, never by inventing:

- **Bits no part reads.** A reader ignores them, so every value there
  reads back the same and a writer would have to pick one. The first
  version wrote zero; nothing in the schema said zero, so such a region
  now gets no writer (`bit N of the tag is read by no part`). Only
  `edges.marked_tag` has any, and it had none for its byte order already.
  A format that needs them states them, with a part covering them.
- **A tag varint's length.** protobuf reads a non-minimal tag; every
  writer writes the minimal one, as the builders write every varint, and
  `tlv-non-minimal-tag` already reports that the reading side accepts
  more than one encoding.
- **CoAP's extended lengths.** `escape` is derived, and the schema sizes
  only `escape = 0`: the reader refuses 13 and 14, so the writer cannot
  produce them either. Describing them is a reading feature first.

Encode-first would not carry less. `tag = field << 3 | wire` does not say
that `wire` is three bits, which the reader needs and the mask states, so
it would need the widths declared beside it -- at which point both
directions follow from the declared fields, not from either expression.
Where every bit is read by exactly one part, `tag_decode` is that
declaration: a bijection between the tag and its parts, so nothing about
writing is left unstated. Where it is not, the writer is refused and the
gap is named.

`test_a_tlv_item_writes_back` writes, for every corpus region and every
rule of its dispatch, an item in C and reads it back with the region's
own `_read`: the parts handed, the value's length and bytes, the item's
length, and `bounds` for a buffer one byte short. Python, Rust and C++
must write the same bytes or the same refusal, case by case; protobuf's
field 1 = 150 is `08 96 01`, the textbook encoding, as a fixed point a
writer and reader wrong the same way could not give. Shifting a part one
bit too far failed three C tests and two Python ones.

**And by name, where the schema states every part.** A `known` entry keys
an item by its identity and may state the `wire` its value takes, which
is the selector's value: protobuf's `username` is field 2, wire 2. Where
every part the writer is handed is one of those two, the item gets a
writer of its own -- `situ_proto_message_fields_write_username(out, cap,
value, len, &written)`, and the same in the other three -- so a caller
names the item rather than its numbers. CoAP's identity is a running sum
and its `length` is neither, so its options get none; the three `known`
items of protobuf and the four of `edges.typed_tlv` do. The test reads
each item's parts off the `known` entry itself: taking them from what the
backends were handed, it passed with every value off by one, and the
simple form's raw tag was not compared on read-back at all.

### 26.1254 A linked list that loops is malformed, not too deep

openmlx4's item (c) (inbox 20261119T1253Z): FS2 refuses a section whose
`next` points at or before itself, and its schema says so in a `when`,
but a chain that loops back -- `image_info_points_back`, 0xac to 0x68 and
back -- was refused by every reader as DEPTH at `[limit]` before the rule
was asked. The ask was to ask the rule first. Weighed again and declined,
for more than the verdict order it would change in every reader:

- **It would not have been enough.** DEPTH is not decided where the arms
  are: `check` asks the nesting probe first, before any member or rule,
  and the probe follows every link to the cap. Rules ahead of an `at`
  descent leave the loop at DEPTH; the rules would have to steer the
  probe as well.
- **And steering the probe moves the recursion bound onto the rules.**
  `check_below` recurses with no depth count of its own, safely only
  because the probe measured first along exactly the links it will
  follow. A probe that stops at a link a rule refuses, beside a descent
  that follows it, recurses without end on the bytes in question -- a
  stack overflow on hostile input where today there is a wrong reason.
- **It is 0051's rejected alternative.** "Evaluate a `when` wherever its
  members are read" was refused for adding a schedule; rules before a
  descent is one, and which rules may go first (those reading only what
  precedes the link) would make a refusal's reason depend on where a
  field sits.
- **It is more than six places**: the probe and `check` in four
  backends, their one-pass forms, the dissector and both walkers.

What was wrong is narrower and is fixed. DEPTH says the message is well
formed and refused by this build (0054); a chain that comes back to an
element it has passed is endless, no limit would accept it, and calling
it DEPTH reports an attack as configuration -- 0054's mistake the other
way round. So past `[limit]`, a struct whose only way back to itself is
one member placed by `at`, taking no parameter (`traverse.chain_link`),
asks whether the chain loops, and says CONSTRAINT when it does: two
cursors, one stepping twice as the other, meet if it loops, in as many
steps as the probe took levels, with no memory and nothing asked of a
message under the limit. The two equal views are the same element
because a list element is known by where it starts; a tree of links, or
one whose reading depends on what it is handed, keeps DEPTH. The rule's own name is still not the reason: openmlx4's
`image_info_points_back` becomes ConstraintError ("links back to one it
has passed") rather than DepthError or `backwards`.

The same question is asked where a struct holding the chain meets the
depth first -- FS2's image asks the probe of what remains of its frame
before handing `sections` down (26.904), and said DEPTH there after the
chain's own check said CONSTRAINT; and Rust's form of that probe read the
chain over the member's bytes, so its links, offsets in the message, were
taken from the member's start. It follows them through the message now,
as the chain's own check does.

`test_a_located_chain` pins it in all four backends -- a loop to itself,
one entered after a section outside it, one entered after six, and the
chain one byte into an image -- and failed in eight cases without the
change, three more for the image; a chain merely past the limit stays
DEPTH. The walkers still cannot say, as for every message past
their ceiling. No schema in the corpus had the shape, so `edges.situ`
gains one, and the stricter-warning, clippy and mypy sweeps compile it.
They found two faults older than this, in any arm placed by `at`: the C
fuzz harness called its view without the message and did not compile,
and Rust wrote the arm's doc comment and the located accessor's as two
comments with a blank line between, which clippy denies. And the two
walkers named different members for an arm placed by `at` that points
past the message: the C walk named the arm, the Python walk the variant.
26.1237 settled an arm past the frame as the variant's refusal, so the C
walk names the variant now; `edges.linked_list` was the first message
in the corpus to reach the case.

### 26.1253 The embeddable C walker compiles under the stricter flags

26.1227 made the C walker a pair of files a consumer compiles in its own
build, as it compiles `situ.c`, and nothing compiled them under the flags
26.1238 holds generated C to. -Wshadow found 13 inner declarations in
`situ_walk.c` and one in its driver reusing a name the enclosing block
already held -- a run's `count` inside the function's, an `i` inside an
`i`, `err` inside `err`. Each is renamed within its block; the -O2 object
code of both files is identical, instruction for instruction, before and
after. `test_generated_c_takes_stricter_warnings` compiles both files with
gcc and clang under those flags, and failed on the old walker.

### 26.1252 The C rungs compile under the stricter flags with clang

26.1238 held the C accessors to the stricter flags, and 26.1247 the
suites beside them; the rungs' own sources and headers, edit to drive,
were compiled only at the common flags with gcc. With clang, the owned
form assigned an enum field's getter to its integer field, which
-Wconversion will not narrow unasked (10 schemas); with both compilers,
a builder validating a closing member took a message over the caller's
`const` bytes through a cast that discards the qualifier, -Wcast-qual
(matroska and mqtt). The owned copy casts to its field's type, as the
C++ one does, and the builder casts through `uintptr_t`, the message
type having no const form and the validation only reading. The C suite
test compiles every rung source and header too, and failed on the old
emitters.

### 26.1251 The Rust check, vector and fuzz suites pass clippy

26.1240 and 26.1242 held the Rust modules to clippy; the suites beside
them are crates of their own, carried no allow, and are what `cargo
clippy --tests` reads. Two lints denied by default stopped the build: a
check writing a whole byte as `(raw[i] & 0x00) | v` (`erasing_op`, 35
schemas), and a harness of one struct dispatching on `data[0] as usize
% 1` (`modulo_one`, 10); about 1100 `style` and `complexity` warnings
came with them, in 64 of 69. A whole byte is written outright, as the
arm selector beside it already did; a one-struct harness calls its one
function, still taking the selector byte so that an input means the
same in every backend; and the suites carry the modules' allow. The
clippy test builds every schema's suites with `-D warnings` and failed
on the old emitters.

### 26.1250 The C++ owned form's names stay out of the fields' way

26.1241 compiled rung 2 in C++ for every schema with the common flags;
the header's own stricter set (26.1239) and clang++'s -Wshadow, asked of
every rung header, found the owned form alone at fault, in 19 schemas:
`backing` and `decode` took `data` and `len`, and a struct with a field
of either name has that field in scope there. 26.1241 had already met
the run-time half of this -- the bare name assigned the parameter, and
`this->` fixed it -- without the warning that names the shape. Every
parameter and local of the two functions takes the `situ_` prefix now,
not only the two that collided in this corpus, since a field may be
named `store`, `view` or `at` as easily. The edit-layer test compiles
each header under the stricter flags with clang++ and -Wshadow, and
failed on the old emitter.

### 26.1249 Every generated Python module passes `mypy --strict`

`test_every_generated_module_type_checks` held the base module to
`mypy --strict` and nothing held the rest. Over every schema's highest
rung, check suite, harness and vector suite, the builder failed in 60 of
62: it imported `Message` (and netlink's `NATIVE_BIG`) from the schema
module, which only imports them from the runtime, and `--strict` refuses
a name a module does not re-export; a variant arm's value left the arm
class as `object` and was measured, sliced and `to_bytes`'d as though
typed (174 errors); two runs of different elements in one builder gave
one local two types; and a stuffing codec's `out` was annotated
`bytearray` where the builder hands it a `memoryview`. edges' owned form
had a field named `int`, after which `int` in an annotation names the
field. The names come from the runtime now, an arm's value is cast to
what that arm's maker takes (unchecked, as the maker's annotation is),
each run's element is named for the run, a codec's `out` is `bytearray
| memoryview`, and an owned form that shadows `int` or `bytes` spells
the builtins by module. `test_every_generated_python_type_checks.py`
checks each schema's files together and failed on the old emitters. It
runs mypy from outside the directory: from inside, json's `json.py`
shadows the standard library mypy imports itself, and mypy segfaults.

### 26.1248 The C++ check suites compile under -Werror

26.1244 built every schema's C++ `gen-checks` suite with `-Wall -Wextra`
and no `-Werror`, so a warning passed. g++'s -Wextra warned in 50 of 62:
a byte-reach check tested `i >= 0u && i <= N`, and `-Wtype-limits` says
the first half is always true. The C emitter met this long ago and
writes the range through `_outside`, which drops a vacuous bound; C++
now asks the same function rather than a copy of the old expression.
The test compiles the suites under the header's flags (26.1239) with
`-Werror`, and failed on the old emitter.

### 26.1247 Every generated C suite compiles under clang's -Wall

The same lens over the C files beside the accessors: the harness, the
check, vector, tamper and codec-test suites and the derived codecs.
`make test-c` builds them with gcc, which does not report an unused
`static inline` function; clang's -Wall does, in the file that defines
it, and three generators wrote one. The derived codecs defined
`situ_span_byte` in every schema whose kernels never read through it
(54 of 62); a check or vector suite that compared only integers or only
bytes left the other comparison unused (37); and a codec-test file with
no property to test left the runner unused (57). The span reader is
emitted only where a kernel calls it, and the runner names both
comparisons, and the empty main names the runner. An old/new diff of
every schema's derived, check and codec-test files shows those lines
and nothing else. `test_every_generated_c_suite_takes_stricter_warnings.py`
compiles every such file with gcc and clang under the stricter flags of
26.1238; it failed on the old emitters.

### 26.1246 Every C++ fuzz harness builds under the consumer's warnings

26.1245's lens, one language over, where that entry left C++ to `make
fuzz-cpp`: that target needs clang's libFuzzer, and the four-way harness
compiles the same driver with no warnings asked, so nothing held the
harness to the flags `test_generated_cpp_takes_stricter_warnings` asks
of the header it includes. Under clang++'s -Wshadow 54 of 62 harnesses
did not compile: the driver named its message buffer `held` and its
length `n`, and every probe's block declared a `held` of its own, three
of them an `n`. The buffer is `whole` and the probes' counts are `count`
now; the printed text is unchanged, so the differential's comparison is
too. `test_every_cpp_fuzz_harness_runs.py` builds each harness with g++
under every flag that test asks, links and runs it on a fixed message,
and checks clang++ with -Wshadow besides; it failed on the old emitter.

### 26.1245 Every Rust fuzz harness builds under `-D warnings`

The same lens as 26.1244 over `gen-fuzz`. Rust's harness keeps libFuzzer
behind `cfg(fuzzing)` and has a `main` that reads one input from stdin so
that it does not rot between runs; nothing in the gate built it, since
`make fuzz-rust` needs cargo-fuzz. Built with rustc's `-D warnings`, 17
of 69 did not compile: a struct whose minimum is zero was guarded by
`data.len() < 0` (`unused_comparisons`), 26.1240's comparison in another
file. The guard is left out where the minimum is zero, and every harness
builds and runs on a fixed input (`test_every_rust_fuzz_harness_runs.py`,
failing on the old emitter). C++'s harnesses are `make fuzz-cpp`'s.

### 26.1244 Every schema runs its checks in C++, Rust and Python

Section 1's test scaffolding is golden vectors and a fuzz harness per
schema in each language; `gen-checks` is the capability-conformance
suite beside them. C's suites are built and run over the corpus by
`make test-c` and `gen-tests` has `test_every_vector_target_builds_and_runs`,
but the other three targets of `gen-checks` were exercised only by a
fixture here and there -- the gap 26.1241 found in rung 2, one level out.
Run over the corpus, all 69 schemas' suites built and passed in C++,
Rust and Python, so nothing needed fixing; `test_every_schema_runs_its_checks.py`
and its Rust file hold them there. A positive control: dns's Python
suite with `id` read little-endian fails three checks and exits 1.

### 26.1243 Python's owned forms decode the corpus

26.1241's census imported every Python owned form and called that a
pass, which for Python it is not: a fault is found at the call. Each
`<struct>_owned.decode` run on every corpus vector of its struct raised
AttributeError in cpio, id3 and ustar, on `reserved0` -- the unnamed
member the compiled backends had failed to build over, here at run time.
It is left out as theirs is. A test now decodes every such vector (19 at
present, held above 15); it fails on the old emitter.

### 26.1242 Every Rust rung passes clippy

26.1240 held the accessor module to clippy; the rung modules beside it --
`_build.rs`, `_edit.rs`, `_frame.rs`, `_relate.rs`, `_converse.rs`,
`_drive.rs`, `_reassemble.rs` -- carried no allow. Compiled together at
each schema's highest rung, radiotap's stopped on a lint clippy denies,
`modulo_one`: its builder padded to a one-byte boundary as
`(1 - at % 1) % 1`. A pad to one byte pads nothing and is not emitted
now. About 330 `complexity` warnings, nearly all in `_build.rs`, failed
`-D warnings` behind it. `clippy_allowed` puts the accessor module's
allow, one constant now, after each rung module's opening comment. Every
schema's Rust at its highest rung is clean under `clippy -D warnings`,
held by `test_every_rung_passes_clippy`; it fails on the old emitters.

### 26.1241 Rung 2 compiles for every schema, in every target

Walking section 1's ladder against the corpus: `situc build --layer edit`
-- the owned form beside the builder, and carried by every rung above it
-- had an every-schema compile in no backend, where the frame rung has one
in all four. Built and compiled over the corpus, it did not compile for
14 schemas in C, 27 in C++ and 20 in Rust; Python imported all of them.
A consumer at `--layer frame` and up received the same broken files.

The faults were classes, shared by the three owned forms because C++ and
Rust take C's list of members:

- an unnamed member, `<pad>` or `<reserved0>`, copied under that name into
  a struct that is not C (seven schemas) and read through an accessor
  nobody emits; it holds nothing a caller reads and is left out;
- a byte run sized by an expression, `u8 data[length - 1 - pad]`, read
  as a scalar's `_get` (http2, mpegts, ogg, quic); it is a run with a
  `_ptr` and `_len` like one a field sizes;
- a fixed struct's view acquired with a length its signature does not
  take (bmp, telemetry, edges' `pinned`);
- a varint, a text number or an enum read by its fallible or typed getter
  where the copy holds the integer: `_value` and `_bits` are the reads
  that cannot fail, and C++ casts the enum class;
- a field named for a C keyword (`int`, `class`), which takes
  `bare_name`'s underscore as the C++ accessors already do; and in C++ a
  field sharing a parameter's name (dnsname's `data`), assigned the
  parameter until it went through `this->`;
- two shapes the copy cannot hold, emitted anyway: a member placed by `at`
  (bmp's `pixels`, reached through the message rather than the view) and
  a run of elements wider than a byte (edges' `marked.samples`). Those
  structs are refused by name now, on stderr, as a variant already was.

`test_every_schema_edit_layer_compiles.py` builds every schema at
`--layer edit` in the four targets and compiles each file (imports, for
Python); its held-out list started with the 61 pairs above as strict
expected failures and is empty. An ARP reply decoded through the C, C++
and Rust owned forms gives the same nine fields.

### 26.1240 Generated Rust passes clippy

A consumer's `cargo clippy` over every schema's generated module stopped
outright in 32 of them: three lints clippy denies by default.
`absurd_extreme_comparisons`, 234 sites in 31 schemas -- a length compared
below a struct's `SIZE` or `SIZE_MIN` of zero, which a `usize` never is;
`erasing_op` in `example/register` -- a field that is the whole word,
cleared with `self.0 & !(0xffffffff << 0)` before it was set; and
`bad_bit_mask` in `edges` -- a shift amount masked with `& 7` and then
guarded against 64. Each is gone where it was emitted: the comparison is
left out where the constant is zero (`_below`), the whole-word field is
`Self(value)`, and a masked amount below 64 takes no guard.

Behind them, about 6500 warnings in 67 of the 72 schemas, each failing
`cargo clippy -D warnings`. They are almost all `style` and `complexity`
-- an `else { if }` kept the schema's shape, a cast spelt out a width
that happens to match -- and how generated code reads is the generator's
to answer for, so the module allows those two groups beside the
`dead_code` it already allowed (relate.rs already allowed one lint by
name). The rest were fixed rather than allowed: `suspicious`'s doc
comment over a blank line (five notes that document nothing are `//`
now, and the decoder's note sits on its function), and the runtime's
`map_or` and indexed loop. `correctness`, `suspicious` and `perf` are on
and clean in every schema. `test_generated_rust_passes_clippy.py` holds
the module to `clippy -D warnings`; it fails on the old emitter.

### 26.1239 Generated C++ compiles under the warnings a careful consumer adds

26.1238's census for C++, over every schema with g++ and clang++ and
`-Wold-style-cast -Wcast-qual -Wmissing-declarations -Wextra-semi
-Wzero-as-null-pointer-constant -Wshadow` and more. clang reported 14904
old-style casts in every schema, all inside `situ.h`, the C runtime
`situ.hpp` includes: C casts in a C header a consumer cannot edit. g++
did not, and reported 72 `-Wuseless-cast` there instead. `situ.hpp` now
quiets those two for the C header alone, with a diagnostic push and pop
around its include. The emitter itself wrote one C cast, in a
`[remaining]` run's room less what follows it (rtp, three sites); it is a
`static_cast` now.

Left, and said in the test: g++'s `-Wuseless-cast` over generated code
(945 casts naming a width the operand already has -- explicit on purpose,
and the flag is GCC's alone), and g++'s `-Wshadow` where a parameter or
local is named like its class (json's `value` and `element`, the schema's
naming). `test_generated_cpp_takes_stricter_warnings.py` holds every
schema to the rest with both compilers, `-Wshadow` with clang++; it fails
on the old header and emitter.

### 26.1238 Generated C compiles under the warnings a careful consumer adds

After 26.1235, the next common flags over every schema's generated C, with
gcc: `-Wpedantic -Wshadow -Wcast-qual -Wstrict-prototypes
-Wmissing-prototypes -Wundef -Wcast-align -Wredundant-decls` and a few
more. Four findings, two of them API rather than noise:

- **`check` undeclared for 121 structs in 33 schemas.** The source defines
  `<struct>_check(view, &which)` for every struct; the header declared it
  only where a member carries a check id, so a caller asking which check
  refused a fixed header -- whose minimum is still refused -- had no
  prototype to call. Declared for every struct now.
- **A register's buffer pair.** The five register structs of
  `example/register` had `check` and `validate` over a `situ_view_t`
  defined in the source, external, while their header is the bus API of
  section 15 and declares neither. No longer emitted.
- **`volatile` cast away for a moment.** A register's pointer was
  `(volatile uint32_t *)(void *)(block + addr)`; the middle cast is
  `volatile void *` now (`-Wcast-qual`).
- **Shadowing and repeats.** The one-pass check's cursor `at` was shadowed
  by blocks it copies in from `check_below` (13, `-Wshadow`); those
  blocks name theirs `check_at` and `run_at`. A recursive cycle's
  prototypes were declared once per struct of the cycle, 683 repeats in
  six schemas; the header keeps the first. Ten repeats remain, a codec's
  decoder declared per coded member and one prototype after its
  definition, and `-Wredundant-decls` is left out of the test for them.

`test_generated_c_takes_stricter_warnings.py` compiles every schema with
the first six of those flags; it fails on the old emitter. Apart from the
renames, the cast and the declarations, the generated text is unchanged:
the old and new output over the corpus, normalised for those, differ in
nothing but the added `check` prototypes and the register source's bodies.

### 26.1237 The Python walker names a refusal made inside a nested struct

`report.failed_check` names the check that refused from what the walk
records on its way out, and `_validate` handed nothing down to a nested
struct, an arm, or a run's elements: a refusal made in one recorded no
identity and the answer was CANNOT_SAY, where the C walker named the
inner check. Over the corpus's vectors, each cut by a byte and with each
of its first 24 bytes flipped, 315 of 1325 refusals were CANNOT_SAY.
The identity comparison in `test_walker_c` skips CANNOT_SAY, so none of
them had ever been compared.

The record is handed down now, and a variant whose arm answers a bare
BOUNDS or VERSION -- no arm selected, an arm past the frame -- records
itself, as the C walker does. Every one of those refusals is named: 260
by the inner check, 31 as the variant's, and 24 turn out to be a nested
`when` (BY_MESSAGE, which the C walker answers the same way). All 1300
the C walker can be asked about agree with it. Held in
`test_a_walker_names_a_nested_refusal.py`: every refusal over that
population named, and the pcapng message of 26.1236 pinned in both
walkers; both fail on the old walk.

### 26.1236 The walkers ask what follows a variant first only where the four do

`make fuzz-walker-c-differ`, pcapng: a `block` of type 6 cut a byte
short, with a nonzero pad in its `enhanced_packet`, was BOUNDS in both
walkers and CONSTRAINT (`must_be_zero`) in the readers. 26.1163 had the
walkers hold the fixed members after a variant to the frame before
validating its arm, because the four do that -- but they do it only where
they cannot measure the variant (`_arm_tails`: `_variant_length` is
None), and the walkers asked it of every variant. A variant the four
measure has its arm validated first and what follows reached after it,
like any member. Both walkers now ask `_variant_unmeasured` /
`variant_unmeasured` first: an arm holding a run of records with no
fixed size, or a struct with no extent of its own. Checked against the C
emitter's `_variant_length` on all 112 variable variants in the corpus
(two unmeasurable, both in `edges`) and on ten constructed arm shapes:
none differ. The pre-26.1233 walker gave the same BOUNDS. Held in
`test_walker_c.py` (`test_the_tail_after_a_measured_variant_comes_after_its_arm`),
failing without the change.

Found beside it, and closed by 26.1237: a refusal inside a nested struct
or an arm recorded no identity in the Python walker, so `failed_check`
answered CANNOT_SAY where the C walker named the inner check.

### 26.1235 Generated C and C++ compile without a clang warning

Every-schema compiles held the generated code to `-Werror` through gcc
and g++ only. Through clang, with the same flags, 21 schemas produced 188
warnings, all of four kinds, each on by default or in the tests' own set:
a lone comparison wrapped twice, `if ((arg_order == 0x4949u))`
(tiff, edges; `-Wparentheses-equality`); `sum()` and `offset(s)`, typed
`int64_t`, handed to the unsigned leaf bound implicitly (ogg, edges;
`-Wsign-conversion`); a C++ span walk keeping a counter only a counted
run reads (fifteen schemas; `-Wunused-but-set-variable`); and a getter
the one-pass derivation made for a struct the set then refused or did not
keep (keystore; `-Wunused-function`). A single marker literal or `default`
guard is now bare, as a `case` arm's always was; the leaf takes an
explicit `(uint64_t)`, the same conversion said out loud; the counter is
emitted beside the count; and `made_for` emits only the made getters a
kept check calls. `test_clang_compiles_every_schema.py` compiles every
schema's C and C++ under clang with each backend test's own flags, and
fails on the old emitters.

### 26.1234 The C walker names no check for a message that validates

Found while timing 26.1233 over CBOR: `situ_walk_failed_check` on
`9F 01 FF` -- an open array, accepted -- answered placement 19, check 7:
`items`, `terminated`.
Its header promises `SITU_WALK_NONE` and the no-check sentinel where the
struct validates, and it poisoned `why` before the walk to keep that
promise, but a check that refused on the way and was then not the answer
-- `items` recording its `terminated` check before the break byte
ended the run -- left its identity behind. 38 of the
corpus's 234 accepted vectors came back naming a check, in cbor, json,
http, smtp, gzip, dnsname, flac and radiotap; the old walker did the
same, so 26.1233 did not cause it. `report.failed_check` answers CLEAN from
the verdict, so the two walkers disagreed on every one.

The identity comparison in `test_walker_c` could not see it twice over:
its driver prints `clean` from the verdict without reading `why`, and it
skips every message the Python walker calls CLEAN -- an intersection
hiding what one side reports. `failed_check` now clears `why` after the
walk where the verdict is OK, the Python walker's rule in the C walker's
words, and `test_a_clean_message_names_no_check` asks `why` itself on
every accepted corpus vector and every vector shortened by a byte.

### 26.1233 The C walker holds a frame's sizes while it validates it

/go run 43 measured the two walkers at scale, the leftover of run 42's
census. Both are linear -- the Python walker's scan copies a slice of the
message, not the rest of it, and an array of 16,000 numbers took four times
what 4,000 did -- but the C walker, which fuzznet embeds to validate blobs
whose schema arrives at run time (26.1227), validated a 375 kB JSON array
in 2.1 seconds. Each check asks its member's offset; an offset is the sum
of the sizes in front of it; and `chain_bits_deep` held those sizes only
for the length of one sum. So the next member's offset measured them all
again, nested structs and their delimiter scans included: 35 struct
measurements per array element.

`validate_deep` now gives its frame a `walk_sizes` for the whole of the
frame's validation -- the memo `struct_extent` and `chain_sum_held` already
used, keyed by message, length and shape, so a nested frame's measurement
misses it rather than reading it. 22 measurements per element, the array in
1.5 seconds, and gzip 2.57, dnsname 2.47, pes 1.84 and rtp 1.77 times fewer
instructions over their vectors; fixed-size structs skip it and are
unchanged. Verdict and failed check agree with the old walker on all 246
corpus vectors and 7,380 mutations of them.

Tried and dropped: holding a variant's arm choice the same way, and giving
every measured child a memo rather than only a self-recursive one -- no
measurable gain either. Each element is still measured separately by the
run's walk, its `while` test, its own validation and its value's, but a
one-pass validation, as 26.1196 did for generated code, would not buy
much: a throwaway build answering every repeated `struct_extent` from a
cache was only 1.2 times faster again. The rest is the table walk itself
-- decoding a placement row and binary-searching a side table at every
question -- which is the price of reading the layout from an image rather
than from compiled code.

### 26.1232 A delimited member's span is one scan

HTTP followed JSON in /go run 42's census, and half of a request head's
instructions were `situ_scan_any` over a header value ending at `"\r\n" |
'\n'`. Each value was scanned three times: its span was its content's scan
plus `took_from`, a second scan asking which alternative matched -- "two
scans for one span, which is what the alternation costs", the comment said
-- and its check asked `terminated` for a third. A single delimiter paid
the same: the span added the delimiter's length where `terminated`, a
second scan, said it was there. But one call answers both halves: the
offset and the length that matched, or for one delimiter the offset and
whether it fell short of the limit.

So every backend's `span_from` scans once now and adds `took`, or the
delimiter's length where the scan stopped short of the limit. And C's
`situ_scan_any` and Rust's `scan_any` reject an alternative on its first
byte before its length and room checks, which every position paid for
every alternative. Request and response heads check 1.73 and 1.56 times
fewer instructions in C (the span alone 1.44 and 1.38), 1.63 and 1.62 in
C++, 1.87 and 1.74 in Rust. JSON, whose numbers end before a separator
rather than consuming it, and SMTP are unchanged. A span dropping `took`
splits the four readers over HTTP.

### 26.1231 Python's scans read no further than the delimiter

Found measuring 26.1230's Python side at two sizes, as
`a-loop-that-asks-a-walk` says to: a JSON array of numbers validated in 18
us a byte at 19 kB, 27 at 85 kB and 76 at 373 kB -- 28 seconds for one
document. Every scan in the Python runtime began `bytes(data)[:limit]`,
and a member's view runs to the end of the message, so finding the comma
two bytes on copied the rest of the message, once per scan and three scans
per number. `scan`, `scan_any`, `scan_any_relaxed` and `skip` all did.

`scan` and `scan_any` find through `_first_of`, which searches a window of
64 bytes and widens it fourfold only while the answer could still change:
no match yet, or one that a longer alternative, or an earlier one running
past the window's edge, could displace -- final once every alternative
starting at or before it fits in the window. The quoted and escaped scans
and `skip` walk a byte at a time already, and index a `memoryview` now
instead of a copy. The same array is linear: 8.8, 7.8 and 7.7 us a byte,
373 kB in 2.9 s; an array of strings 5 to 6 us a byte at every size.

The other runtime functions that copy are handed a member's own bytes.
The C, C++ and Rust scans stop at the match. The Python walker's scan
slices the rest of the message too, but its cost per byte (about 300 us
through `listing_of`) hides it at 19 kB; left as it is.

### 26.1230 A scan for the first of several bytes

After 26.1228 JSON led /go run 42's census, 200 to 500 instructions a byte,
and a third of an array of numbers was one function: a number is `before
',' | ']' | '}'`, scanned by `situ_scan_any`, which for each byte tries each
alternative with a length check and a match loop -- about 170 instructions
to find a comma one or two bytes on, three times per number (its span, its
check, its length).

Where every alternative is one byte and nothing quotes or escapes them
(`byte_set` in `situc/codegen`), C and C++ call `situ_scan_bytes` and Rust
`scan_bytes`: the first byte of the message in the set, `took` one where
there is one -- `scan_any`'s answer for such a list, without the loop
around it. The member's table is the set itself, and nothing else is
emitted for it. JSON and sexpr are the corpus's two schemas with such a
member; JSON's vectors check 1.11 to 2.16 times fewer instructions in C,
1.05 to 1.76 in C++, 1.05 to 3.58 in Rust, none more.

Python keeps `scan_any`, which finds each alternative with `bytes.find` in
C already; a byte loop written in Python would cost more. Its JSON is
linear in the document -- 10 us a byte from 2 kB to 19 kB -- so the copy
`bytes(data)[:limit]` makes is of the view, not the message.

`test_a_byte_set_scan_is_scan_any` asks both functions of 2004 buffers in
the C and Rust runtimes and holds every answer equal; a scan skipping the
first byte fails it.

### 26.1229 Generated code no longer depends on the process's hash seed

Found by 26.1228's old-against-new diff, where `dnsname` and `wasm` moved
under a change that could not reach them: `situc build` wrote `dnsname` in
C++ and Python, and `wasm` in Python, differently from one run to the next.
The one-pass walks (26.1196 on) lift the methods their checks still call by
iterating a `set` of the names a regular expression found, and a set of
strings iterates in the order of Python's string hashing, which is salted
per process. Nothing was wrong in any one output -- the same methods, in
another order -- but a consumer committing or vendoring generated code saw a
diff with nothing changed, and a build keyed on its bytes rebuilt for
nothing.

Every loop over a set in the four one-pass modules and the one in C's
emitter is sorted now; the rest only rewrote text, where the order cannot
show, and are sorted so that none needs that argument. The map, the wire
signature and a packed image were already the same under every seed.
`test_generated_code_is_the_same_every_run` generates the corpus in all
four targets under two seeds and compares the trees; with C++'s lift
unsorted it names `cpp/dnsname/dnsname.hpp`.

### 26.1228 A CBOR string arm is checked in the walk that measures it

/go run 42 counted C's instructions per byte over every corpus vector:
CBOR was the costliest by far, 220 instructions for the one byte `00` and
674 for an empty byte string `40`. Its item is a cycle (26.1196) whose
string arms, `any_bytes` and `any_text`, are not of the cycle, so the walk
measured each and then validated it (26.1223): the validator measured the
byte string again inside, and an empty string read its head six times.

Both are structs of the flat set (26.1206) -- derived, then dropped, since
neither gains alone and nothing called them. The flat set is derived before
the cycles now, and a cycle's leaf arm whose struct is in it is checked by
that struct's own fast check, narrowed to what it measured, as a run's
element is; the set keeps what a cycle calls.

Only where the leaf's walk gains: a struct worth its fast check, or one
whose walk descends into another of the set, as a CBOR string's chunks do.
Taken for every leaf, it made a JSON number 1.5 times dearer, its value's
offsets asked again by checks written for the slow path, and gained CBOR's
integers 1.07. Measured, old tree against new, every vector of the three
schemas with such a cycle: CBOR's strings 1.73 to 1.75 times fewer
instructions, an indefinite one 2.3, arrays and maps holding strings 1.2 to
1.4; every other vector of CBOR, JSON and sexpr the same. Generated C
changes for CBOR alone, across the corpus.

Tried and kept out: `situ_view_sub` inline in `situ.h` (28% of a CBOR
array's cost is its calls) moved the count by under 1% either way and the
object by 0.3%.

C++ and Rust followed, each with the same rule over its own flat set:
CBOR's strings 1.59 times fewer instructions in C++ and 1.37 in Rust, an
indefinite one 2.17 and 1.70, arrays and maps holding strings 1.12 to 1.35;
every other vector of the three schemas the same. Python too, where its
flat set has the leaf at all (26.1213 keeps out a leaf whose fast check
costs more than measuring it): CBOR's strings 1.28 to 2.18 times faster by
the clock, the rest within the clock's noise and the code of JSON and sexpr
unchanged.

### 26.1227 The C walker, packaged to embed

The holder, 2026-12-02: "package the C walker for embedding", for
fuzznet's stores, whose blobs a schema describes when the store is created
at run time -- a format no generated code was built for, which is 0026's
case. The C walker (0035) read and validated by index only; a program
holding a schema it learned at run time has names.

So the walker reads the image's `--metadata` names (section tag 12) and
answers `situ_walk_struct_find` and `situ_walk_placement_find` by exact
name -- a struct's, or a placement's dotted path. An image without names
answers UNSUPPORTED, a device's usually being packed without them; an
unknown name, a prefix included, CONSTRAINT. `make walk-lib` builds
`libsitu-walk.a`, and `make install` puts it and `situ_walk.h` beside
`libsitu.a` and `situ.h` (in `libsitu-dev`), with the two sources under
`share/situc/walker/c` for a tree that vendors, as fuzznet's embedded builds
do. Still no allocation and nothing from libc.

Held by `test_an_embedded_walker_finds_by_name`: every struct and placement
name of every corpus schema found at the index the Python walker reads it
at (73 schemas; two declare no struct), the two refusals told apart, and a
program built outside the tree against what `make install` staged -- linked
to the library and again from the vendored sources -- validating Matroska's
vectors and a cut stream by struct name as the Python walker does. An
off-by-one in the found index fails all three.

What a store would ask next and this does not give: reading a member by name
in one call (find, then `situ_walk_read` by index, is two), and writing --
the walker reads.

### 26.1226 A streamed Matroska cluster is walked once

A Matroska file written by a muxer that cannot seek back has clusters
of unknown size: their children run `before` the next top-level ID `|
end`. C's flat one-pass check (26.1206) refused the chain: `cluster`'s
`peek u8 width`, behind an element ID of no one size, had no
`_get_from`, and the children run no `_ended`. So each cluster's children
were walked five times per check -- once for the cluster's extent, then
twice at each of two variant levels, to see that the arm fits (26.777)
and again in its `_view`. GStreamer's streamed file cost 102
instructions a byte, against 27 for the sized one, linear in clusters
(gdb: 335 walks for 67).

Now the one-pass derivation makes a getter's `_get_from` from the getter
itself where the emitter made none, if the getter asks the view nothing
but its offset, and a `before ... | end` run asks no `_ended`: every exit
of its walk ends the run, and its check asks nothing of which. That
second point needed care. A fast element check that refuses reports no
span, which the walk read as the run's end, and a document cut one byte
into its last cluster's child was accepted where `check` refuses it --
found by the flat-set test's mutations. On a refusal the walk now
measures the element the slow way, once, to learn whether it ends the
run or is malformed; `_unread` reads past that one marked line.

Instructions per check, against 6de8ed46 at -Os: streamed Matroska 2.41x
fewer (56,094 to 23,265; 3.5x at 64 clusters), the sized file 1.06x,
pcapng's file 1.68x (its block's getter now made), wasm's module 1.12x;
no corpus vector costs more. keystore's output changes the same way and
has no vectors. C only: C++, Rust and Python keep their own flat sets.

### 26.1225 Two dialects of one format, and where they part ways

Decided by the holder 2026-12-02, from inbox 20261202T1154Z (each side
reads a field by its own definition): `situ-walk dialect left.image
right.image` asks two descriptions of one format, each packed with
`situc pack --metadata`, the same bytes and reports where they part --
*acceptance* (one refuses what the other takes) and *meaning* (both take
the bytes and read different values, the smuggling shape). Seeds from
`--vectors` and `--bytes`, seeded mutations of them, each disagreement
shrunk. RFC JSON against a copy with `[leading_zeros = allowed]` gives
`03` from the corpus in 5,000 mutations, 9.6 s. It lives in the walker
because `situc` never walks an image (0026, as amended); the first cut
was `situc dialect` and `test_the_compiler_does_not_import_the_walker`
refused it. `walker/report.py` gains `listing_of`, one struct's part of
`listing`. Design and options rejected:
`doc/decision/0071-two-dialects-of-one-format.md`.

A clean run is a claim only about structs some input opened. A struct
taking an argument is never read (the command has no way to supply one),
and one whose seeds are all shorter than it opens on nothing, yet each was
listed as compared under *no disagreement*; every struct of fuzznet's
`media/json.situ` is opened by a JSON seed, so the gap is in schemas with
arguments or fixed heads longer than the seeds. The report now names each as
`not read, no input opened` or `not read, needs arguments`, and the
command exits 2 when no struct was read, so that a gate fed seeds that
open nothing fails instead of passing.

### 26.1224 Every cursor keeps a counted run's count

The holder's word, 2026-12-02, on 26.1221's open question: add the field.
C's `situ_cursor_t` (and C++'s, an alias of it) and Rust's `Cursor` gain
`total`, which a counted run's `_next` fills on a pass's first call and
compares against after, as Python's `Cursor` already did. A count placed
behind another run is found by walking that run, so asked on every call a
pass over bitcoin's 100 outputs walked its 100 inputs a hundred times:
550,561 instructions in C, where 25 outputs cost 40,186. Now 25,662 and
6,461 -- linear.

A zeroed cursor (`situ_cursor_t c = {0};`, `Cursor::default()`) is what
every consumer starts from and keeps working; a C cursor filled field by
field must zero `total` too, and a Rust struct literal must name it. The
runtime's comment says so. fuzznet's `wire/json_walk.c` writes
`situ_cursor_t cursor = { 0u, 0u };`, which still zeroes `total` but now
draws `-Wmissing-field-initializers` from `-Wextra` in GCC and Clang;
told, with `{0}` as the fix, since the file is theirs. `test_every_cursor_keeps_a_count_behind_a_run`
holds the three backends' shape; `test_a_cursor_walks_a_run_as_its_index_does`
that each `_next` still answers as `_at` does.

### 26.1223 C validates an arm outside the set where its walk measures it

The CBOR chain: an item's byte-string arm is `any_bytes`, no struct of
the item's cycle, so the walk measured it plainly and the checks then
opened the arm's view -- measuring it again -- and validated it, whose own
check measured its counted arm twice more. A one-byte item, `40`, read
its length varint 13 times and cost 1,132 instructions; CBOR items were
the costliest checks per byte in C's corpus.

The walk's helper for such an arm now measures it, cuts its view and
validates it there, as it calls a set arm's fast check: the variant's
selected arm and length are what the walk found, the checks read the
arm's view off them, and their block validating it goes. Only an arm
with no arguments, placed where the variant is, and only the block that
selects that arm by its index, so a variant whose name stands for set
and plain arms alike keeps the plain arm's check (26.1208's lesson).

CBOR items 1.07 to 1.90 times fewer instructions, the median 1.49; nothing
else in the corpus moves. C++ and Rust took the same helper, each dropping
the `match` or block that opens the arm by its accessor's name: CBOR items
1.24 to 2.06 times fewer in C++ (median 1.65), 1.28 to 2.16 in Rust
(median 1.59); nothing else moves in either. Their walks-once tests let a fast
method measure and validate a struct outside the cycle in exactly the
helper's spelling, and nothing of the cycle. Python took it too, its
check dropping the arm's block by `_arm_<name>`: CBOR items 1.43 times
faster at the median, up to 1.78, JSON values up to 2.27, Matroska's
documents 1.87; no changed schema below 0.93, the noise.
`test_an_arm_outside_the_cycle_is_validated_where_it_is_measured` holds
the shape.

### 26.1222 A C leaf placing many members by measure tries its walk

Python's 26.1213 in C. C derived its leaves already, as callees of a
parent's walk, but a leaf's own `check` tried its fast check only by the
rules for structs holding structs (26.1206), so a QUIC initial packet,
seven members placed behind lengths, found each offset again for every
check of it.

Measured rather than carried over. Every flat struct trying its walk
gained QUIC's initial packet 2.18, PES 1.35 to 1.82, TLS's records 1.42
to 1.70 -- and lost CoAP 0.40 to 0.49, ogg's page 0.51, SMTP's command
0.52, DTLS's record 0.55. Python's measure of what the walk spares the
checks does not separate them in C, whose measures sit in header
functions the check text calls once; the count of members placed by a
measure does: every gain past the noise had five or more, every loss
three or fewer. A leaf with five or more tries it now.

Over every corpus vector, in instructions: QUIC's initial packet 2.18
times fewer, TLS's records 1.62 to 1.91, PES 1.35 to 1.82, the git pack
index 1.15; nothing more.

### 26.1221 A Python cursor reads a counted run's count once

26.1218's shape in the cursor. A counted run's `_next`, derived from
`_at` (0060), refuses an index past the count, and asked the count on
every call -- in all four backends. A count placed behind another run is
found by walking that run: a pass over bitcoin's 100 outputs walked its
100 inputs a hundred times, 39 ms in Python and, in C, 550,561
instructions where a quarter of the outputs cost 40,186.

Python's `Cursor` already keeps what a pass learns once -- the run's walk
of starts -- so it keeps the count too: `total`, read on the first call.
The pass over 100 outputs takes 0.64 ms.

C's `situ_cursor_t`, C++'s cursor and Rust's `Cursor` have two fields each,
and consumers build them -- `= {0}`, a struct literal -- so a third is a
change to an interface fuzznet and raidcfgd hold. Settled by the holder
the same day: added (26.1224).

### 26.1220 An extent guards every byte its lengths read

A walk hands an element's extent whatever is left of the frame, and the
extent guards the fixed prefix before reading lengths out of it (26.322).
The prefix was counted in whole fixed bytes, and a getter the lengths call
can sit in the byte after them: WebSocket's `frame` has one fixed byte --
`fin`, the reserved bits, `opcode` -- and its key's length reads `masked`,
a bit that shares the next byte with the payload length and so adds
nothing to the offset chain. C's `check` over a stream whose last frame
was one byte read a byte past the buffer. ASan found it once the stream
joined C's flat set (26.1219) and the one-pass agreement test asked its
slow check, which had never been asked of a stream.

The guard now covers every getter the lengths call at a static offset, by
the scalar's own width, in C and in C++, which had the same guard and the
same overread (`stream::frames_fits`, found by the same test); its answer
stays the fixed size, as Rust and Python read the absent bit as zero and
come to the same one. Only WebSocket's frame changes in the corpus, its
guard from one byte to two. `test_an_extent_reads_no_byte_past_a_short_tail`
holds C's with an exactly sized buffer and fails on the guard before; the
C++ agreement test holds C++'s.

### 26.1219 C, C++ and Rust take a `[remaining]` run into the flat walk

Python's 26.1216 in the other three. Once 26.1217 took the count out of
the span walk, C's refusal of a Matroska document said what Python's had:
no `_ended`, since a run the frame ends has none. Each backend's walk
derivation now takes `while (at < limit)` with no `_ended` where `_fits`
exists, and accepts the walk only where it lands on the frame's end; the
checks read `_fits` as true and drop the loop the walk descended through.
Matroska's documents and elements, TLS's extension list, wasm's module and
WebSocket's stream join the sets.

In instructions, old against new: Matroska's documents 1.32 to 2.11 times
fewer in C, 1.94 to 2.17 in C++, 1.42 to 1.98 in Rust; wasm's module 1.39,
1.24, 1.04; TLS's records 1.2 to 1.27, 1.10 to 1.17, 1.09 to 1.13; in C
an MPEG-TS stream 2.05 and an HTTP/2 connection 1.25.

The exception, measured over the whole corpus in C: an HTTP/2 frame or a
TS packet checked on its own costs 24 to 36 instructions more (0.88 to
0.97), though its check is unchanged. The stream's walk compiles each
child's fast check, so the helpers those share gain callers and GCC at
`-Os` emits them out of line -- the frame's payload views, `nonneg`. A
check of the stream is what gains, and `-Os` is the size the project
builds for; `--no-one-pass` leaves the fast checks out where a deployment
checks single frames and would rather not pay.

### 26.1218 A run's count is read once per walk

26.1217's shape, one step out: a loop whose condition asks something that
walks. A counted run's walks asked its count in the loop's condition or
body -- C, C++, Rust and Python's `_span_from`, Python's `validate` loop,
and the `required` loop in C++, Rust and Python -- and a count is a field,
but a field placed behind another run is found by walking that run.
Bitcoin's outputs are counted by `output_count`, which stands behind the
inputs, so every output walked every input: a transaction of 100 inputs
and 100 outputs cost 581,537 instructions to read the field after the
outputs in C and 1,364,967 to check, and in Python 81 ms to read it,
126 ms to validate and 39 ms to frame with `required`.

Each walk reads the count once, ahead of the loop -- a local named for
the run in Python, `total` in the others, each where the loop's own
`pos` and `n` are declared -- after the count is framed, so the value is
the one the first pass of the loop read. The one-pass derivations parse
the same loop with `total` in its condition, and Python's drops the
count's line with the cursor's where the walk descended.

Now 16,231 instructions to read the trailing field in C and 106,595 to
check; in Python 1.1 ms, 3.3 ms and 0.67 ms. `_at`'s bound and `_next`'s
are asked once per call and stay.

### 26.1217 A run the frame ends is walked once per pass

Found measuring 26.1216 in C. `x[remaining]` over elements of no single
size has no count in the message, so its `_count` is a walk of the run --
and three accessors asked it inside their own walk. C's `_span_from`
looped `while (n < <run>_count(view) && at < view.limit)`, re-walking the
run on every element: 200 elements' span cost 2,062,228 instructions, 50
elements' 133,078. C's and Python's `_at` asked the count before walking,
and `_next`, derived from `_at` (0060) to make a pass linear, inherited
it: a pass of 200 elements with the cursor cost 2,121,574 instructions in
C and 46 ms in Python. C++ and Rust never asked.

The walk stops exactly where the count would -- an element of no extent,
or one past the frame, ends both -- so a walked run's loops ask nothing
else, and Python's `_at` refuses only a negative index before walking. A
counted run keeps its count, which is the run's own bound. The span of
200 elements is 9,817 instructions, the cursor pass 29,419 in C and 0.61
ms in Python. In the corpus that is Matroska's elements and document
children, ISO-BMFF's boxes and TLS's extension list, each a public
`_span`, `_at` and `_next`. `test_a_run_the_frame_ends_is_walked_once`
counts a Python pass and holds C's loops to no `_count`; that the cursor
still answers as `_at` does is `test_a_cursor_walks_a_run_as_its_index_does`.

### 26.1216 Python's flat walk takes a `[remaining]` run

A run of the set's structs that fills its frame had no `_ended` -- it ends
where the frame does -- and Python's walk derivation asked for one, so a
Matroska document, whose segment children fill it, stayed out of the flat
set (26.1208): its children were measured for the offset chain, walked
again by `children_fits`, and a third time by `validate`'s loop, at 4.7 us
a byte.

The walk now takes the form: `while at < self._len:`, where an element of
no extent or past the frame breaks it, is accepted only where it lands on
the frame's end. That is `_fits` exactly -- every element whole, the last
ending at the frame -- so `children_fits()` reads True in the checks and
the loop, which the walk descended through, goes. Matroska's documents
validate 1.2 times faster; nine schemas' Python changes, none slower past
the noise (0.96 at the lowest, rerun).

### 26.1215 C, C++ and Rust ask for the arm that is present too

26.1214's shape was not Python's alone. Ranked by instructions per byte,
C's costliest checks were small JSON values and CBOR items -- 600 to 1,100
a byte -- and a JSON value's check opened all five arms' views, each
absent one finding `kind` behind its whitespace: eleven scans of the lead
per value. C++ and Rust did the same through their own arm accessors.

Each now asks the arm's present test first, as the negation of the test
its accessor refuses on (C's `_arm_guard`, C++'s new `_arm_absent`, Rust's
`_arm_guard`), inside the line that called the accessor, so the one-pass
derivations see the same block; Rust's recognises the `match` behind its
test.

C's offset rewrite (26.1211) reached only the header's accessors, so the
checks in the source asked `kind` once per arm and once per arm's length.
It runs over the source too, with the header's answer types, holding a
measure only where its first use is asked whatever happens: held ahead of
the cascade on the discriminant, a CBOR item measured all five arms' lengths
and cost twice what it did (0.51). A function that frames a view of its own,
as `required` does, is left alone.

In C++ and Rust the guard pays only where the discriminant's getter guards
itself and is held, which is where it has no static offset
(`traverse.discriminant_is_placed`); at a static offset it is one more
read for the arm that is present, and HPACK's blocks cost 10 to 14 per
cent more in Rust, mpegts' packets 3 in C++. So there they guard only a
placed discriminant -- JSON, S-expressions, DNS names and Matroska in the
corpus. C guards every arm; its absent-arm views are calls.

Over every corpus vector, old against new, in instructions: C nothing
more, JSON values up to 1.84 times fewer, the median 1.02; Rust JSON
values up to 1.83, S-expressions and DNS names to 1.2; C++ 1.00 to 1.07.
The one exception: Rust's two Matroska documents cost 0.75 and 1.1 per
cent more, whose element ids are placed and whose getter Rust does not
hold. `test_a_check_asks_for_the_present_arm` holds the shapes.

### 26.1214 Python asks for the arm that is present, and its discriminant once

What was left of a small JSON value's cost in Python, 370 us for nine
bytes, was not measuring: it was `validate` finding its arm. Each
struct arm of a variant was validated through its accessor under
`try/except VersionError`, and the accessor of every arm not present
read the discriminant and raised. A JSON value has five such arms, so
each value raised and caught four exceptions, each after a whitespace
scan to find `kind`.

`validate` now asks the arm's present test first, the same test the
accessor raises on the negation of (`_arm_guard` answers both), so
skipping an absent arm is what the `except` did; the `try` stays for the
accessor's other refusals. The one-pass derivation names such a block by
its `_arm_<name>` and drops it where the walk descended, as before.

And a getter is a measure for 26.1211's rewrite where it cannot raise --
a number read by `_read` or `_bits`, answering 0 where the frame does not
reach it -- as is a lead asked at a constant: the arms' tests asked `kind`
once each, and `kind` asked its lead twice. Held, as C, C++ and Rust hold
a self-guarded getter.

Over every corpus vector, old against new interleaved: median 1.37 times
faster, the middle half 1.01 to 1.61; small JSON values 2.1 to 3.3, an
MPEG-TS packet 3.9, CBOR items up to 2.4; nothing below 0.90, the
run-to-run noise.

### 26.1213 A Python leaf holds the offsets its walk found

26.1212's last line. A struct holding no struct of no one size stayed
out of Python's flat set (26.1208), and so did its own `validate`: each
check placing a member behind one of no one size derived that offset
again. Radiotap's checks spelled every field's offset out -- a chain of
each presence bit and alignment before it -- and read 1,633 to 1,948
bits for a header of 18 to 114 bytes, 1.4 ms for 36.

Such a leaf is in the set now for its own `validate` only; a parent
still measures it the slow way, which is what made a leaf lose as a
callee (0.72, 26.1208). The walk holds each member's start as
`o_<name>`, as C's does, and the checks read it in place of
`self.<name>_offset` and of the chain the emitter spells inline, the
latest member's chain first since it holds the earlier ones. A property
the checks read is lifted over `o_` as over `e_`.

When `validate` tries it was measured, not reasoned. Trying it wherever
a member is placed behind one the walk measured gained radiotap 6 to 11
times and lost ogg's page 0.53, DTLS's record and x509's certificate
0.80: their checks were cheap already, and the walk is a second pass.
What separates them is how much measuring the walk spares the checks --
calls to an extent, span, offset, length, walk or scan, `advance` and
`align_up`, counted in `validate` and in the rest: radiotap 924 and 28,
ogg 7 and 5. Every loser spared 8 or fewer, every gain past the noise
13 or more, so a measured member counts from 10. FLAC's frame header,
1.2 to 1.4 times faster sparing one, is the gain given up.

Over every corpus vector, old against new interleaved: radiotap 6 to
10.6 times faster, QUIC's initial packet 6.7, TLS's records 2.3 to 2.8,
gzip's members 1.3 to 2.9, bitcoin's transaction 1.9, PES 1.6 to 1.8,
the git pack index 1.6, RTP 1.4 to 1.6, cpio 1.2 to 1.4; nothing below
0.90, the run-to-run noise. `test_a_leaf_places_its_members_once` holds
radiotap under 200 bit reads a header (136 to 189 now) and fails against
the emitter before this.

### 26.1212 Python validates a run of leaves where it walks it

The flat one-pass check (26.1208) left Python a DNS message of 134 bytes
at 1.2 ms. A profile named two causes, neither the language's.

A run of structs outside the set was measured by its span and then
walked twice more by `validate`'s own lines: `_labels_ended` asked
whether the run ended, and a loop validated each label. Each label's
two-bit form was read 16 times. The walk now validates each element where
it measures it and records where the run ended -- a `while` run at its
condition's break or, under `| end`, at the frame's end (netlink's
attributes ran at 0.60 until that second case); an `until` run where
`_ended` says -- so `_labels_ended` reads `True` and the loop goes.
A struct whose walk does that tries its fast check from `validate`, as
one with a member behind a descended one does.

And a run of the set's structs was checked twice: its walk called each
element's fast check, and `_check_fast_rest` still held the loop
validating each element, because the block was named by its first
`self.` -- `self._len`, or a count's read -- rather than by its element.
Every resource of a DNS message was validated twice. A block is now
named by `_<member>_element.validate()` where it has one, and its cursor
and count lines go with it.

The runtime reads a byte by index where a field lies within one: `_bits`
and `_read` sliced and called `int.from_bytes` for a DNS label's form.
That alone took the message from 1.19 to 0.90 ms. A `Message` over a
memoryview of wider items now counts bytes, which the index needs and
`len` already assumed.

Over every corpus vector, old against new in one process, five rounds
interleaved: the DNS message 2.9 times faster, its question 1.7, a name
1.3 to 1.4, HTTP's heads 1.4, netlink's message 1.26; nothing slower than
the run-to-run noise. `test_a_run_is_walked_once` counts, over one DNS
message, each label validated once and each name walked once, and fails
against the emitter before this.

Left: a leaf whose members are delimited, or placed by presence bits,
re-derives each member's offset in every check of `validate` --
`status_line` scans its version 38 times, radiotap reads 1,600 bits for
36 bytes (1.4 ms). Leaves stay out of the set as parents' callees
(26.1208); taking one in for its own `validate` is the next step.

### 26.1211 An accessor asks its offset once

The builders-and-setters lens the holder asked for (2026-12-01). A
builder writes each member once and validates the result, linear since
26.1206; a message's builder frames each element, validates it, and then
validates the whole, three passes and no worse. What was not linear in
its constant was the accessor: a getter or setter of a member placed
behind one of no one size asked its offset twice, once to see the member
fits the view and once to read or write it, and each ask measured
everything in front --

    return situ_in_bounds(view, situ_resource_rtype_offset(view), 2u)
        ? (uint16_t)(situ_get_be16((situ_base(view)
                                   + situ_resource_rtype_offset(view)) + 0u))
        : (uint16_t)0;

12 of DNS's 35 C getters and setters, 16 of radiotap's 129, in every
backend (C++ and Rust repeat `walked_(0u)` or `owner_extent()`, Python
`self.owner_extent`). GCC does not merge the two at `-Os`.

Rather than teach each template that writes an accessor, the finished
output is rewritten, one small module per backend (`offset_once.py`): in
a function asking the same measure more than once, the answer is held in
a local declared before the first use. Exact, because a measure is a
function of the view and its bytes, so it applies only where nothing in
the function writes before a later use, nothing both writes and loops,
and the first use is a statement of the function's own. It runs after the
one-pass checks are derived, which read the functions as written.

`rtype` read, `ttl` read and `ttl` written on a DNS resource: C 966 to
470 instructions, C++ 886 to 436, Rust 929 to 552, Python 37 to 26 us.

A getter answering a number and an extent are measures too, and a
variant's length read its discriminant once per arm: a DNS resource's
extent asked `rtype` six times, each a walk of the owner name. C, C++ and
Rust hold those the same way, the local typed as the function returns
(C reads it off the definition; `__typeof__` is not C11). The resource's
C extent went from 955 to 633 instructions; checks barely moved, the
one-pass walk (26.1206) having already stopped asking. Python's cascade
binds its discriminant once already.

Only a getter that guards its own read moves: one at a constant offset
reads unguarded, trusting a guard beside it in the same expression
(`fits && x() == 1`), and held ahead of that guard it read past a missing
value -- ASan in `test_the_cpp_reader_reads_nothing_past_a_missing_value`,
gate g55. Offsets and extents answer safely on any view. And C++ asks
through `this->`, a method's own local (`check`'s `sink`) sharing a
getter's name; with `auto`, since `kind()` answers a number in one class
and an enum in TLS's `record`.

### 26.1210 The flat one-pass check in Rust

The last backend. Rust validated the 134-byte DNS message in 166,914
instructions. The derivation is C++'s in Rust's forms: `self._walked(n)`
becomes the walk's marks, a plain member's `X_extent()` the span it
measured, a method still called the slow way is lifted into a method of
the view's one-pass `impl` block, and a child's check is dropped where it
is a statement validating a member the walk descended into
(`self.owner()?.validate()?;`), a `match` on an arm of the set, or a block
whose comment names one. `check_which` tries it after `*which` says no
member refused, by C++'s measured rule (26.1209).

A lifted helper is `<accessor>_lifted`: Rust names an arm's view after the
arm, so `<accessor>_fast` was the arm's measure's name too, and gzip and
MQTT did not compile. Python had the same collision, where the later
`def` replaces the earlier without a word; it is renamed there and in C++
as well.

Instructions per validate over every corpus vector, against 67235e3b: the
DNS message 10x fewer, gzip's members 1.45 to 8.6, BLE 1.8, bitcoin 1.6,
HTTP's heads 1.46, FLAC's stream head and wasm 1.28, the DNS name and
question 1.2; none costs more beyond a single instruction (CoAP's 33 to
34). Held by `test_a_flat_struct_is_checked_in_one_pass_in_rust.py`.
The census of Rust's `len() - at` sites (26.675) grew in five schemas by
the lifted copies, each read and each behind `len() < at`.

### 26.1209 The flat one-pass check in C++

26.1206 in this backend. The generated C++ paid more than C had: 187,294
instructions to check the 134-byte DNS message (C's was 132,757). The
derivation is C's and Python's, in C++'s forms: `walked_(n)` becomes the
walk's marks, a plain member's `X_extent()` the span it measured, and a
method still called the slow way -- `rtype()`, an arm's view taking an
out-parameter -- is lifted into a `_fast` method declared in the class and
defined after it, its body the method's with the same replacements and
what it reads passed in. A run's walk with no depth, a struct member that
is not a variant, an arm measured with no depth, a run ended at its `max`
and an aligned field are recognised as in C. A child's block is dropped
where the comment above it names a member the walk checked -- an arm by
its own name, Python's lesson -- or, with no comment, where the first
member it calls is one.

`check` sets `*which_` to "no member" before the fast check is asked, so
an acceptance leaves the answer `check` would; inserted first, the
agreement test saw `0/0` where the slow check said `0/4294967295`.

When `check` tries it was measured three times. C's rule cost pcapng's
block 0.77 (its trailer behind a packet the set does not hold); a member
behind any descended child cost FLAC's frame header 0.84 (its CRC behind
one leaf); a member behind a costly child only lost gzip's 8x. What holds:
a run of the set's structs descended, or a member placed behind two
descended members -- gzip's optional fields in a row -- or behind one
that is a run or holds a struct of no one size. Instructions per check
over every corpus vector against the compiler at 67235e3b: the DNS
message 19.2x fewer, gzip's members 2.0 to 8.2, bitcoin 4.0, the DNS
question 2.0, BLE 1.9, MQTT 1.7, HTTP's heads 1.5 and 1.7, wasm 1.24,
FLAC's stream head 1.15; none costs more.

Held by `test_a_flat_struct_is_checked_in_one_pass_in_cpp.py`, C's test in
this backend; letting every child's block go turns it red.

### 26.1208 The flat one-pass check in Python

26.1206 in this backend. The same sweep over the generated Python: a DNS
message of 134 bytes validated in 4.4 ms, 552 calls to `owner_extent_from`
and 380 to `_walked` for ten resources -- the measurement C repeated,
in a language where each repeat is a call.

Rejected first, measured: memoizing every measure (`_walked`, `*_extent`,
`*_span`, `*_fits`, `*_ended`) for the duration of the outermost
`validate`, keyed on the message object and held only on its thread. No
generated code changed, and the DNS message ran 4.2 times faster, but over
the corpus the median vector ran at 0.94 and the slowest at 0.42: a
wrapper on every measure and every `validate` costs more than the reuse
it buys where measures are cheap or asked once. It was reverted.

The walk, then, as C's: the cycle's derivation for a flat set, children
first, with Python's forms. `self._walked()` in the checks becomes the
walk's `marks`; a plain member's `self.X_extent` the span it measured;
a property the checks still read the slow way -- `rtype`, which asks
`_walked()`, or an arm's view, which asks the discriminant -- is lifted
into a helper method whose body is the property's with the same
replacements, applied again inside it. A run's walk with no depth, a
struct member that is not a variant, and an arm measured with no depth
are recognised; a measure with no `_from` form finds its base itself,
and one the class declined to emit refuses the struct -- the suite's
unmeasurable `name` raised `AttributeError` reaching for `labels_span`,
and C++ shares the guard.

Python differs in two places, both measured. Leaves stay out of the set:
a child's fast check here makes a view, calls a method and catches an
exception, which costs more than measuring the child again -- a DNS name
walking its labels' fast checks ran at 0.72. And `validate` tries the
fast check only where a member is placed behind one the walk descended
into: C's rule, a run of the set's structs or a member behind any
struct, let FLAC's stream head run at 0.66 and pcapng's block at 0.79.

A block is dropped from the checks only where it validates what the walk
checked, and for a variant that is the arms of the set, not the variant:
CBOR's `any_bytes`, a chunked arm in the set and a counted one not,
accepted `00` -- a counted string missing its major type -- until then;
the agreement test found it.

Over every corpus vector, old against new in one process, five rounds
interleaved: the DNS message 3.5 times faster, its question 1.6, HPACK's
blocks 1.3, MQTT's connect 1.2; nothing slower than the run-to-run noise,
the lowest ratios (0.91) all in schemas where nothing tries the fast
check. Held by `test_a_flat_struct_is_checked_in_one_pass_in_python.py`:
every corpus schema with vectors, its vectors and 300 mutations, validated
with and without the fast checks at every struct holding one, exception
and `which` alike; where a fast check accepts, its span is the extent and
the slow check accepts.

### 26.1207 Radiotap's aligned fields in the one-pass walk

26.1206 left radiotap out: a variant of pads at a run-time offset -- each
field aligned to its own size, chosen by its `present` bit -- gave no
cursor walk, `_steps_over` answering None. Its check cost 13,000 to
26,000 instructions for a header of 18 to 114 bytes, two dozen offsets
each summed from the start, three times a field.

`_steps_over` now takes `aligns`, asked by C's flat walk only, and
answers such a variant as an `align` step; the walk aligns the cursor
with the expression the offset chain uses (`_alignment`), so the two
cannot place a field apart. The other backends' walks ask nothing and
see no change. And a flat struct may end in its frame -- radiotap's
`unparsed[remaining]` -- since its walk measures the rest of the view as
`check` reads it; a cycle's child still may not, its frame being its
parent's.

Radiotap's nine vectors now cost 8.5 to 11.6 times fewer instructions;
the frame-ending rule let HPACK's representations in too, 1.06 to 1.16
times fewer, and MQTT's connect, 1.87 times fewer. The agreement test holds radiotap, and
aligning by one instead of the chain's expression turns it red.

### 26.1206 A flat struct is checked in one pass too, in C

A sweep of every corpus vector through its generated C `check`, with no
consumer asking: the holder's standing word (2026-11-26) is that the
generated code's performance is live work once a construct has settled.
Most checks ran at a few nanoseconds a byte. Two did not: a DNS message
of 134 bytes cost 132,757 instructions, 27 us, and a radiotap header of
24 bytes 5.5 us. Neither recurses, so 26.1196's one-pass check was not
theirs.

The DNS cost was measurement repeated at every level. A resource's
`rtype` sits behind its owner name, so every read of it measured the
name, and the check read it six times per arm cascade; the run of
answers was measured again for its fit, its span and the offset of each
run after it; each measure of a resource re-measured its name. 1,064
calls to `situ_resource_walked` for ten resources.

The cycle's machinery now derives for a *flat* set: the structs of no one
size that take no arguments, children before parents, each measured by
its own fast check where its parent's walk descends into it. What it
needed beyond the cycle's form, each found by the derivation refusing:

- a run's walk with no depth (`_span_from`), and a run's `_ended` that
  also answers yes at its `max` (`return n >= 128u`);
- an arm measured with no depth, for a variant whose arm is in the set;
- a plain member's span kept (`e_`), so its view and each arm's offset
  read what the walk found;
- an accessor still called the slow way -- an arm's view, which asks
  the discriminant and the arm's offset -- lifted into a helper whose
  body is the header's, with the same replacements, and the offsets it
  reads passed in;
- a member read by a longer name than its own: id3's `extended_header`
  is a flag of its own, not an accessor of the variant `extended`;
- a member with no closed length -- a variant one of whose arms is a
  coded stream -- refuses rather than asks its length: openmlx4's `mfa`
  crashed `situc build --layer edit` on the assertion, a shape the
  corpus does not hold and `schema_check.py` did, and the suite's
  `test/schema/edges.situ` crashed it through a variant's arm. Every
  tracked `.situ`, built in C and Python at `view` and `edit`, now
  builds.

Two checks keep it sound, since a fast check only ever accepts and
`check` falls back to the slow one for any refusal. A child's block is
dropped from the checks only where the comment above it names a member
the walk descended into -- a `[holds]` block over a byte run is not
one, and TLS, whose record holds a handshake, stays out of the set. And
a run is recognised by its span walk in the flat form too: missed, HTTP's
header fields, a run to an empty line, were taken for one field and the
rest accepted unread. The agreement test found that one.

Which struct's `check` tries it first was measured, not reasoned. Every
flat struct first: SMTP's command, two delimited runs, ran at 0.39 -- the
walk was a second scan in front of the first. Every struct with a child
of the set: HPACK's `field`, a variant, at 0.84, since one struct
descended saves one walk at most. What gains is a run of the set's
structs, which the slow check walks for its fit, its span, its end and
its elements, or a member behind a struct, found by measuring it; only
those try it, and a leaf -- a DNS label, an HTTP header field -- is kept
where a parent's walk calls it. Instructions per check over every corpus
vector, user space, against the compiler at 67235e3b: none costs more;
DNS message 20.4x fewer, gzip members 3.9 to 20.9, bitcoin 3.3, DNS
question 2.6, BLE 1.9, HTTP heads 1.6 and 1.75, flac and git 1.1 to 1.5,
wasm 1.14. What it costs is code: the nine schemas it reaches grow by 30
to 50% in `.text` at `-Os`, the corpus by 9.7%, and `--no-one-pass`
leaves it out (26.1201).

Not yet reached: a struct taking arguments, such as DNS's rdata arms;
radiotap, whose aligned arms gave no cursor walk, followed in 26.1207. C++, Rust and Python keep the cycle-only form; the port is the
same derivation in each emitter.

Held by `test_a_flat_struct_is_checked_in_one_pass.py`: every corpus
schema with vectors, its vectors and 1,200 mutations, checked with and
without the fast checks, verdict and `which` alike at every struct that
tries one; where the fast check accepts, its span is the extent and the
slow check accepts; every acceptance taken fast. With the run recognised
the cycle's way only, it goes red on HTTP.

### 26.1205 A scaled number may refuse a leading zero

The holder's word on the register item 26.1202 left open ("do the json
leading zero attribute", 2026-12-01). `example/json` read `[01]`, the
last spelling it accepted and `json.loads` refused. No new attribute:
26.1166's `[leading_zeros = refused]` now sits on a `scaled` number too,
and the other three rules still do not -- there is no hex case, and a `+`
or a `-0` in a scaled number are 0056's grammar rather than a spelling
bit.

What made it more than a placement: every reader's test was "a `0` and
anything after it", which over an integer's digits is a leading zero and
over `0.5` or `0e3` is not -- 0056 refused `[minimal]` on a scaled
number for exactly this. The test is now "a `0` before another digit of
the radix", the same verdict on every integer, in the C runtime
(`situ_digit_of`, which C++ shares), Rust's and Python's, and both
walkers. Before it, `0.5` was refused by all six readers alike.

The map keeps a scaled number `NonCanonical` whatever it refuses:
`10` and `1e1` survive the rule (0056, 0063). The wire check reads the
rule gained as `backward`. Verdicts by hand in all four backends and
both walkers, `0`, `-0`, `0.5`, `0e3` and `100e-2` accepted and `01`,
`-01`, `00`, `00.5` and `007e1` refused, with the C runtime's old test
put back as the control: red
(`test_a_text_number_spelling_is_the_schemas.py`).
`test_json_situ_accepts_only_json.py` holds the schema to CPython's
decoder with no exception now.

### 26.1204 An SMTP reply separator is `-` or a space

The lens 26.1202 left, over the other text schemas: a structural byte no
constraint pins. http delimits every member with a scan and sexpr's
opening bytes are chosen by a `switch`; smtp's `reply_line.separator`
was a bare `u8`. So `250Xbad` was a reply line, and `250\r\n251 ok\r\n`
was ONE line whose separator was the carriage return and whose text was
`\n251 ok` -- two lines framed as one. It is a closed enum of the two
bytes RFC 5321 section 4.2 gives now. The code-alone last line the RFC
also allows (`250\r\n`) is not described by this schema, and is refused
rather than misread; `test_an_smtp_reply_separator_is_one_of_two.py`.

### 26.1203 An integer closed to an enum is a narrowing, not a break

`situc wire --check` called a member retyped from `u8` to an enum over
`u8` BREAKING, "the same bytes now mean something else" -- `example/json`
closing its separators (26.1202) got two of them, and no byte moved. A
closed enum (`unknown=error`) is the integer with its undeclared values
refused, so it is `backward`, as a gained `must_eq` is; an open one reads
every value the integer did, so it is `api`; the reverse of each is
`forward` and `api`. An enum over another width still breaks.
`_retyped_enum` in `situc/wire.py`, beside 26.1129's `_retyped_struct`,
held in `test_the_wire_check_judges_what_moves.py`.

### 26.1202 `example/json` accepted bytes JSON does not

A member's `colon` and `sep`, an element's `sep` and a key's opening
quote were bare `u8`s, so `{"a";1}`, `[1;2]` and `{'a":1}` validated in
all four backends and both walkers, extent and all, while `json.loads`
refused them. Six readers agreeing is what four-way differentials cannot
see; CPython's decoder, which nothing here wrote, could.
`test_json_situ_accepts_only_json.py` changes every byte outside a string
of six documents to each of fifteen bytes and asks both: against the old
schema 440 of 1783 changed documents were accepted and not JSON.

`colon` and the key's quote take `[must_eq]`; each separator is a closed
enum, `after_member` (`,` or `}`) and `after_element` (`,` or `]`), so a
byte that is neither is refused rather than taken for the end of the run.
C's check of 250 KB nested six deep goes from 22.5 to 15.9 MB/s, the
price of looking at the bytes.

One spelling stays accepted, named in the schema and the test: a leading
zero (`[01]`). `scaled` reads digits and 0056 keeps it permissive on
purpose (`007` is a fine HTTP length); JSON's rule against the zero is a
grammar no attribute states. Whether one should is in the open register.
fuzznet's own copy, `media/json.situ`, has the same members and is told.

Closing them was the first character literal an enum in the corpus had,
and it found three faults on the way, each fixed in its own commit: the
packer and Rust's vector generator read the literal rather than its
value and crashed on `int(',')`; C++'s and Python's membership check
read the separator through its getter, which measures `held` again, so
neither derived its one-pass check; and C++'s run condition read an enum
behind a mark unbounded, one byte past an element cut off before its
separator.

### 26.1201 The one-pass checks can be left out

`situc build --no-one-pass`, in all four targets, emits no fast check and
leaves `check` (`check_which`, `validate`) going straight to the probe and
`check_below`: the code before 26.1196. The fast checks buy O(n) over
O(n*depth) on a recursive message and cost code -- json's C object at
`-Os` 16.8 to 22.7 KB -- and which matters is the deployment's choice,
not the schema's, the same reasoning as `--materialize` and
`--messages`. On by default, because a check whose time grows with
nesting is the surprise and a few kilobytes are not; verdicts and
`which` are the same either way.

The four `test_validation_walks_once*` files build their slow side
through the same setting now rather than by replacing a method, so the
flag is what they compare against; `test_one_pass_can_be_left_out.py`
asks `situc build` for each target.

### 26.1200 A recursive struct is validated in one pass, in Python

The fourth spelling of 26.1196 (`situc/codegen/python/one_pass.py`):
each class of a cycle gains `_check_fast`, which answers the span it
measured or -1 for "not accepted", and runs `validate_below`'s own lines
as `_check_fast_rest` over the view cut to that span, each recursing
member's extent handed in. `validate` tries it before the probe; any
refusal goes to the probe and `validate_below`, whose exception and
`which` stand.

Python has no out-parameter, so an element of a run that is not
accepted fails the run at once -- in every run this derives, an element
that does not fit already means the run did not end by its own rule. A
`while` run ends at its condition's break, the answer `_ended` reads off
the walk's last element; a terminated run's ending is read off `_ended`'s
exits as in the other three. Blocks are indentation, so a child's check
is dropped as a statement with what it holds.

A counted run walks by its `_span_from_at`, whose `count_only` answer is
dropped and whose count is checked when the walk ends. 20 KB nested six
deep:

    validate      before        after
    json          2.0 KB/s      about 45 KB/s
    sexpr         4.3 KB/s      53.9 KB/s
    cbor          2.4 KB/s      29.5 KB/s

Held in `test_validation_walks_once_in_python.py`, in process, as the
other three are; turning off a run's ending fails it.

### 26.1199 A recursive struct is validated in one pass, in Rust

26.1196 and 26.1198 in this backend's spelling
(`situc/codegen/rust/one_pass.py`): each view of a cycle gains
`check_fast`, which walks as the cursor extent does, measures each
recursing member by that member's own `check_fast`, and hands what it
measured to `check_fast_rest` -- `check_which_below`'s own lines -- over
the view cut to `&self.bytes[..at]`. `check_which` tries it before the
probe; any refusal falls back to the probe and `check_which_below`.

As in C++, offsets are expressions over extents, so the checks need only
each recursing member's extent handed in. Unlike it, the methods go in a
second `impl` block per view at the end of the module, which Rust
allows; a child's check is a statement (`self.held()?.validate_below()?`)
or a `match` as often as a block, and all three are dropped; and the
module's `-D warnings` is answered by an `allow` on each method. One
thing the module's own list does that the derivation had to learn: an
element of it may hold several lines.

About 250 KB nested six deep, `-O`, `validate`:

    validate      before        after
    json          0.56 MB/s     24.3 MB/s
    sexpr         1.30 MB/s     21.5 MB/s
    cbor          0.92 MB/s     22.5 MB/s
    json, flat    1.6 MB/s      12.1 MB/s

Held in `test_validation_walks_once_in_rust.py`, as C++'s is; a read past
a view panics here, so the overread C needs a sanitizer for is an exit
code. Turning off a run's "ended by its own rule" fails it.

### 26.1198 A recursive struct is validated in one pass, in C++

26.1196 in this backend's spelling (`situc/codegen/cpp/one_pass.py`):
each class of a cycle gains `check_fast`, which walks its members as the
cursor extent does, measures each recursing member by that member's own
`check_fast`, and hands what it measured to `check_fast_rest` --
`check_below`'s own lines -- on a copy of the class over the narrowed
view. `check` tries it before the probe; any refusal falls back to the
probe and `check_below`, whose verdict and `*which_` stand.

Two things differ from C. Offsets here are expressions over the members'
extents rather than named accessors, so phase two needs only each
recursing member's extent (`held_extent()` becomes `e_held`) and every
offset after it follows. And a method cannot narrow `this`, which is why
the checks are a second method on a second object. The definitions sit
after every class, as the cycle's deferred bodies do. The same refusals
as C's keep a cycle in today's form: a fast method still calling
something that measures a subtree, a recursing member the walk does not
reach, an arm placed elsewhere.

About 250 KB nested six deep, `-O2`, `validate`:

    validate      before        after
    json          0.47 MB/s     20.4 MB/s
    sexpr         1.10 MB/s     16.5 MB/s
    cbor          0.72 MB/s     15.6 MB/s
    json, flat    2.5 MB/s      13.6 MB/s

Held in `test_validation_walks_once_in_cpp.py`, on the inputs the C test
makes: the structure, and agreement with and without the fast methods on
verdict and `which` at every class of the three cycles, the fast span
equal to `extent()`, every acceptance taken fast. Turning off a run's
"ended by its own rule" fails it.

### 26.1197 A struct holding the recursion is not taken for an empty one

Found by 26.1196's agreement test: CBOR's `map`, validated by itself,
accepted `a2 19` -- two pairs declared, the first key cut short -- in all
six readers. A walk that measures an element at zero asks whether the
element can really be empty (`never_empty`, 26.735's sibling), and asked
the layout's minimum; the layout gives a struct holding the recursion a
minimum of zero, so `pair` read as possibly empty though each of its two
`item`s is at least a byte. The cut key measured zero, the run stopped
there, and `_fits` answered yes.

`traverse.may_be_empty` asks the members instead: a fixed byte, a nested
struct that cannot be empty, or a variant none of whose arms can makes a
struct never empty; a struct reached again or a run that may hold nothing
says "may", the old answer. The four backends ask it through
`never_empty`; the walkers read it from the image, as bit 8 of a struct's
flags -- "never empty, although its minimum is zero" -- so an image packed
before it reads as it always did, and the minimum, which is also
`SIZE_MIN`, does not move. Held in
`test_a_cut_element_is_not_the_end_of_a_run.py` by a recursive pair cut
short (`r6`), refused by all six; without the change it fails in both
tests. And `map`'s acceptances now all take 26.1196's fast path.

### 26.1196 A recursive struct is validated in one pass, in C

The rest of 26.1175, on the holder's word ("do the one-pass validate,
start with C"). Each level of a cycle measured its children by walking
their subtrees -- `member` asked `held`'s extent to place `sep`, `members`
asked each `member`'s to step its run and `_ended` asked again, `value`
asked its arm's to see that it fit -- and the probe at the top measured
runs the same way, so a document `d` levels deep was walked about `d`
times.

Each struct of a cycle now has `situ_<s>_check_fast`, static in the `.c`
(`situc/codegen/c/one_pass.py`). It measures its members front to back,
as the cursor extent does (26.909), measures a recursing member by that
member's own fast check -- which checks it on the way and hands back where
it ended -- and then runs `check_below`'s own lines with every accessor
behind the recursion given what the walk found. A run's walk is its
`_span_from_at` with each element checked as it is measured, and asks the
exit it took of `_ended`, the same walk answering yes or no; a counted
run must take its whole count. It counts levels as `nesting` does and
gives up past the same bound, so `check` tries it before the probe.

It only accepts. Anything it is not sure of answers "not OK", and `check`
then probes and runs `check_below` as before, so every verdict and every
`*which` is the old one, and a refused message costs what it did plus
the walk that gave up. The derivation reads its own output: a fast check
still calling an accessor that would measure a subtree is refused, and
the cycle keeps today's form. So does one with a recursing member the
walk does not reach: a variant whose arm is placed `at` an offset of its
own takes no bytes and is no step, and dropping its child's
`check_below` accepted located chains too deep or looping to themselves
(`test_a_located_chain.py`; openmlx4's `gph_chain` is that shape, and
keeps its form). json, sexpr and cbor all derive.

About 250 KB nested six deep, `-O2`, `validate` from the top:

    validate      before        after
    json          0.71 MB/s     24.9 MB/s
    sexpr         1.11 MB/s     18.1 MB/s
    cbor          0.62 MB/s     13.4 MB/s
    json, flat    3.3 MB/s      14.8 MB/s   (160000 numbers in one array)

What it costs is code: json's object at `-Os` grows from 16.8 to 22.7 KB
of text, the old checks staying as the refusal path.

Held in `test_validation_walks_once.py`: every struct of the three cycles
has one and calls no cycle struct's extent, probe or `check_below`; with
and without them the two `check`s agree on every input, verdict and
`which`, at every struct of the cycle; where the fast check accepts, its
span is `extent` and the slow check accepts too; and it accepts every
JSON and S-expression the slow check does. Turning off the run's ending,
a counted run's count, or the checks after the walk each fails the
agreement.

The agreement found one fault of the old check's, not this one's: `map`
checked by itself accepted CBOR `a2 19` -- two pairs declared, a key cut
short -- where the fast check gave up and the old verdict stood. Fixed in
26.1197.

C++, Rust and Python are still O(n * depth).

### 26.1195 A builder writes an offset table from the caller's offsets

`indexed` is one of section 1's three paradigms, and the only one no
builder wrote: an index table's entries are the offsets of elements after
it, which no forward writer can compute, so `late_position_refusals`
declined every struct holding one -- SQLite's leaf page the example.
SQLite fills a page from its end, in an order the key does not follow,
so the offsets are the sender's choice anyway: the caller states them,
as a located table's offset is stated (26.1190), and the writer puts the
table down, places each element where its entry says, zeros between,
and reads each back once the message is whole -- two elements placed
over each other read back as neither. The count is computed from the
offsets handed, one number for one fact.

Refused by name: a table with members after it, elements with no
`_required` or that take arguments, a count that is not a field before
it, a base other than the region or a member at a fixed offset, and
entries whose order a marker or the host decides. All four builders. The
test is sqlite3's own: a page it wrote is rebuilt byte for byte from its
offsets and the cells a varint reader in the test splits out, and the
same cells packed from the end in the other order pass `PRAGMA
integrity_check` and read back as the same rows; dropping the read-back,
or Rust's comparison, fails it. The agreement harness hands a table two
inner elements past the table, though the page itself is compared there
only refused alike, its `page_type` being 13.

### 26.1194 A reader opens a sealed region through the caller's open

The receiving half of 26.1192, left open in 26.1193. `_open` takes the
caller's verdict, so a receiver decrypted first and worked out by hand
which bytes were the additional data, which the nonce and where the
ciphertext began -- the split the builder now gets right on the way out,
restated where it is easiest to get wrong and hardest to see go wrong: a
receiver that authenticates the wrong span still verifies its own
sender's messages.

Two pieces. The reader states where a sealed region lies,
`<region>_range(view, &offset, &len)`, from the offset and the extent its
codec gives the interior that `validate` already checks (`_span` is a
delimited member's, so the name is another). And the builder header gains
`<region>_unseal(view, open, ctx, &gate)`: it asks the reader for the
tag's coverage, the region's range, the nonce and the key field, hands the
caller's `open` the same `situ_sealing_t` the seal was handed, and returns
the gate only if `open` said it verified. A refusal zeroes the region:
an AEAD that decrypts before it checks the tag -- OpenSSL's EVP does --
would otherwise leave plaintext nobody authenticated in the buffer.

The gate stays the only way to the interior; `_unseal` is one more way to
earn it, not a way round it, and `_open(view, verified)` stays for a
caller whose primitive is not a callback. It is in the builder header
because it writes the buffer, which is rung 2's permission.

In all four. C++ and Rust cannot return the gate -- its constructor is
private to the reader, which is what makes 14.3 a type and not a rule --
so their unseal takes a function and runs it over the gate, as C++'s own
`with_<region>` does; Python returns it, and C fills the caller's. Each
reader gained `<region>_range`, so the unseal asks the reader in its own
language. One per struct, though a variant's arms are built one function
each: a reader opens the region whatever arm wrote it, and every arm's
region and tag are the same members, so the keystore's comes from its
first arm that seals. Not in a struct that takes arguments, nor where a
delimiter ends the region or the gate is waived, where no reader states a
range.

The test seals and unseals with OpenSSL, reads `inner_seq` through the
gate, and flips a header byte under the tag: refused, no plaintext left.
All four then unseal one toy-sealed message alike, intact and with a
covered byte flipped, with a toy open that decrypts before it checks --
the order that leaves plaintext unless the unseal zeroes it; removing
C's zeroing, or Rust's, fails it.

### 26.1193 A builder writes a MAC or a signature through the same seal

A tag over authenticated bytes that names no codec -- a MAC, a
signature, the shape of a signed firmware header or COSE_Mac0 -- had no
builder ("a tag whose schema names no codec, so there is nothing to
compute it from"): situ cannot compute it, and nothing let the caller.
26.1192's seal is the answer with nothing to encrypt: the builder writes
every member and the tag's slot, asks its reader for the tag's coverage,
and hands the seal that coverage as additional data, an empty text and
the tag. One interface rather than a second `situ_sign_fn`, because an
AEAD over no plaintext is a MAC and a caller holding one primitive
should not need two shapes.

The tag must end the struct, as a sealed region's must, and its
coverage must lie before it. All four builders; C++, Rust and Python
decline it, by name, in a struct that takes arguments, where their
readers are asked without them -- as a located member is there already.
`edges` gains builders for seven structs this way; an eighth,
`blocked_arg`, reaches its next refusal. Tested with OpenSSL's
HMAC-SHA256 checked by Python's `hmac`, and four-way with the toy seal;
shortening the additional data by a byte fails both.

The receiving side, open when this was written, is 26.1194.

### 26.1192 A builder seals a region through the caller's AEAD

Every struct with a `sealed` region had no builder ("that needs a key,
which is rung 3's and not a writer's" -- rung 3 is `relate`, which has
nothing to do with keys). So a sender wrote an encrypted message by hand
while its receiver had a generated reader: fuzznet's `fzn_seal_build` is
that hand-written half, and DTLS, the keystore and `example/packet` had
no sending side at all.

The reader's division already answered it. `_open` takes the caller's
verdict, and 14.6 says the primitive and its key are the caller's while
the bytes it runs over are the schema's. The builder takes the same
division the other way: the plaintext, and a seal -- `situ_seal_fn` and
a context situ never reads, the shape fuzznet's `fzn_aead_ops_t.seal`
already has. situ writes every member, the plaintext, and the tag's slot,
then asks its reader which bytes are which and hands the seal a
`situ_sealing_t`: the nonce the region names, the tag's coverage before
the region as additional data (`<tag>_covered()`, less the region), the
region to encrypt in place, the tag to write, and the value of the field
`key =` names for a caller holding several keys. A seal that fails is
`SITU_ERR_TAG`.

Decided with it, each for a reason a reader could otherwise reverse:

- **The seal runs before the closing validation, not after it.** A
  refusal after the plaintext is down would otherwise leave it in the
  caller's buffer; so the region and its tag must end the struct (they do
  in all three schemas), the message is whole once the slot is down, and
  every refusal past that point zeroes the region and the tag.
- **The caller hands the interior as bytes,** as a coded region's
  content is handed (26.998): the interior's fields are no struct of
  their own, and a builder composing them is a further step. A length
  the caller stated that disagrees with the plaintext -- `hdr.length`
  against the bytes -- is refused by asking the reader where the region
  ends.
- **A callback, not a two-step build-then-seal.** A builder that wrote
  plaintext and left the caller to encrypt the span it reported would
  make an unsealed message one forgotten call away; this one cannot
  return a message whose region was not sealed.
- **Not `impl ... extern "symbol"`.** The schema's extern names are free
  text -- `dtls_record_open`, `app_aead_open` -- with no calling
  convention behind them, and a builder linking a symbol by that name
  would fix one for every consumer. A function pointer fixes nothing.

In all four builders, each with the reader's own answers: C++ takes the
same `situ_seal_fn` C does, Rust a closure over a `situ_rt::Sealing` that
borrows the region and the tag mutably once the reader's borrow is over,
and Python a callable over a `Sealing` whose `text` and `tag` are views of
the message, a seal that raises being `TagError`. Refused by name:
several sealed regions in one struct, a tag
not directly after its region or members after the tag, a nonce or key
that is a struct argument rather than a member written before
(`edges.held_material`), and a region whose reader states no coverage
(`edges.sealed_self_sized`). `test_a_builder_seals_a_region` seals with
OpenSSL's AES-128-GCM and opens what was built with Python's
`cryptography`, using the additional data and nonce where the reader puts
them; a flipped header byte fails the tag, and no refused build leaves
plaintext behind. The four builders seal alike with a toy seal written in
each language, for a packet, a DTLS record under its epoch and a nonce
inside a header, checked against the toy computed in the test; and the
agreement harness hands each a no-op seal and plaintext of the lengths a
header leaves, so `packet` and `keystore` are compared there too.

### 26.1191 A builder checks a table the message already holds

26.1190 left ZIP's archive refused: its central directory is `at
end.cd_offset`, inside the body, at an offset the end record states and
no caller field does. It is not a placement at all. The body takes
`max(remaining, 22) - 22`, so once it and the end record are down the
message is whole, and a located struct after a run that takes what the
frame leaves can only lie in bytes already written. Such a member is no
argument now: the caller's body holds it, nothing is written for it, and
the closing validation -- which already reads a located member where the
reader finds it -- refuses an offset that misses it, one past the body,
or a count the directory does not hold. All four builders.

The rejected reading: take the directory as a value too, and compare it
with the bytes at the offset. Every byte would be handed twice and one
copy could only be refused, so the signature would ask for a value it
cannot use. A located member before the end of the message -- a run
after it, as `edges.located_tail` -- is still refused, since it lands
where no forward writer has reached. The test builds the archive Python's
`zipfile` writes, byte for byte, and `zipfile` reads it back.

### 26.1190 A builder places a located table

From the goal-gap walk after 26.1189: an ELF or TIFF file could not be
built at all. Every member located by an expression was refused but a
last byte run (26.1015, BMP's pixels), and ELF's program and section
tables are two located structs, TIFF's first directory one. A table's
extent is in its own bytes -- a count the header hands it, a count it
starts with -- so the reader cannot say where it ends before it is down,
and C's located view computes it from whatever the buffer held there.

Trailing located members are taken now, each in order. Where the offset
is one field the caller hands (`phoff`, `shoff`, `ifd_offset`), C puts
the caller's bytes there, zeros before them, and asks the reader
afterwards, over what was written, where it finds them and how long they
are: a table longer than its count, an offset behind what is written, or
one past the buffer is refused. An ELF built so is read by `readelf`. The
bytes between ELF's tables, section contents the schema does not model,
are zeros for the caller to fill.

C first, and then the other three, each through its reader's own byte
accessor for the located member, asked once the bytes are down; the
agreement harness's check that `required` measures what was built takes
the frame, which a located member lies past. ZIP's directory, inside the body before it,
was left for 26.1191.

### 26.1189 A builder holds an arm to what its reader reads

The open item 26.1182 left, taken up at the holder's word: a builder
could hold a nested part to the extent its reader states, and a parameter
that chooses an arm to that arm's case. Doing it found a third shape, and
the third was the one a user would meet first.

- **An arm that is a byte run as long as something it names was written
  as ONE byte**, in C; the other three left it out. DNS's `u8 text[rest]`
  could build only one-letter labels, and HTTP/2's default arm
  `u8 other[length]` only one-byte payloads: every other length was
  refused by the closing validation. Such an arm is a span now. Where a
  field of the struct counts it, the field is computed from the bytes as
  every size field is -- DNS's `rest`, the frame's `length` for its
  default arm -- and where a parameter or an expression does, the
  message is held as below. A run of wider elements (`u16 wide[n]`) is
  refused, as a fixed one already was. Asking the same of every arm's
  part found one more: a run its delimiter ends, `u8 line[] until ","`,
  was one byte with no delimiter after it. It is written as a member's
  run is, through the member's refusals, so a `before` run is still
  declined for the reason it is at the top level.
- **An arm only the whole message measures is held to the reader's
  extent.** SETTINGS is `length / 6` entries and GOAWAY
  `max(length, 8) - 8` bytes, handed the frame's `length`; `_validate`
  takes bytes past what an arm reads as trailing, so `length = 3` over
  one byte validated as a nine-byte frame with a byte belonging to
  nothing. 26.1182 declined these builders; they are built now, and once
  the message is whole its `_extent`, with the struct's arguments, must
  equal what was written. Not where the variant states its size: that
  field is computed from the arm, so MQTT's PUBLISH ends where its bytes
  do by construction (and its packet has a `_required`, no `_extent`).
  A struct with no `_extent` to ask is refused by name; two edge shapes
  are, both one-byte writers before.
- **A parameter that chooses the arm is held to it.** A builder per arm
  writes the arm it was called for, and `header_block` handed
  `priority = 0` for its prioritized arm wrote bytes the reader read as
  the other arm. 26.1182 recorded that declining it undid MQTT's
  `publish_body` (26.1022); a check is not a refusal, and the builders
  now refuse another arm's case, or a named case for the default arm. A
  builder taking each arm as a value holds the argument to the tag of the
  arm it is handed (`edges.chain_link`, built unchecked until now).

The same hold reaches the members, which is where HTTP/2's payloads were
refused on their own. A nested struct handed arguments has no `_required`
the writer can call -- `header_block(length = max(length - 1 -
pad_length, 0), priority = priority)` in a padded HEADERS -- and a run a
`max` or a division over an argument sizes has no field to solve for:
GOAWAY's debug data, padded DATA, PRIORITY's field block, and SETTINGS'
`setting entries[length / 6]`, walked as any run of structs is. Each is
now written as handed, its content left to the closing validation and
the message held to its reader's extent; an arm handed arguments before the
end of the message (pcapng's enhanced packet, ahead of the trailing
length) likewise. 26.1016's check against a run's `_len` stays where the
struct takes no arguments, since C's `_len` takes them where it does.

And a run of structs to the end of the message that no `_required`
splits -- an MP4 file's `box boxes[remaining]`, whose last box may run to
the end, and a Matroska document's children -- is the caller's bytes,
taken where the closing validation, which walks every element, takes
them: 26.973's argument for an arm that ends the message, for a run. Both
formats' top-level builders were refused. So is a TLV region at the end
of the message -- CoAP's options, a protobuf message's fields, QUIC's
transport parameters: which items are present is the caller's, so the
caller hands the region encoded and the closing validation walks every
item. No CoAP message could be built before. Taking one encoded left a
byte-order marker's flag unread in a scope with nothing else in it,
which C++ and Rust refuse under their warnings; each marker flag is used
explicitly now.

All four builders, and the agreement harness hands such an argument the
case of the arm it builds -- the help 26.1182 gave it is now what a caller
would do rather than what the builders fail to. `example/http2` gains RFC
9113 6.5's rule that a SETTINGS length is a multiple of six: the reader
took `length = 7` as one entry, and the builder, holding to the reader,
agreed with it. `test_a_builder_holds_an_arm_to_its_reader` pins the bytes
in all four.

### 26.1188 Two runs that share a total, and the advice built on them

Walking the aims after the corpus run: every `situc` command was asked of
the nine formats the run added, and all answered. `advise` -- design
feedback, one of the three things section 1 says sets situ apart -- told
MPEG-TS to "pad every arm to the size of the largest", reporting the
adaptation-and-payload arm at 366 bytes. It is 184 in every packet:
`u8 field[length]; u8 payload[183 - length];` shares one total, and the
solver summed each run at its own maximum. `layout._complements_held`
corrects the worst case where the second run's size is `K - E` for the
first's `E`, the widths agree and `E` cannot pass `K`; only the upper
bound, so no offset and no fixed-size claim moves. MPEG-TS's map and wire
change; no consumer schema has the shape (fuzznet's 73 and openmlx4's pass).

### 26.1187 Ogg joins the corpus

The page under Opus and Vorbis: a 27-byte header, a lacing table of up to
255 segment lengths, and a body sized by their sum -- `sum(lacing)`, which
until now only cpio's and ustar's checks used, never a size. FFmpeg's Opus
file is oracled by mutagen's OggPage, page by page. It needed nothing new
and the readers agreed from the first run.

Its CRC is checked: the page is one `authenticated` region and the CRC
sits inside it, `is crc32_ogg [self_as = 0]`, with the kernel declared in
the schema (`polynomial(width = 32, poly = 0x04C11DB7, init = 0)`), and
the oracle runs `crc_check` over every page FFmpeg wrote. The first draft
left it as bytes on the word of example/png's comment, which said a
checksum inside its own coverage could name no codec; IPv4 and UDP had
done it for weeks (0b1a25ef). The comment is corrected: a stated limit is
tried before it is repeated.

### 26.1186 MPEG-TS joins the corpus, and a check selects an arm zero refuses

The transport stream under DVB, ATSC, IPTV and HLS: 188-byte packets whose
two control bits choose payload, an adaptation field, or both. Each case is
an arm of exactly 184 bytes, so a stream is indexable. FFmpeg's mux is
oracled by tshark's mp2t dissector, packet by packet.

It found one fault. `adaptation_control = 0` is reserved -- `default:
error` -- so a zeroed fixture holds no arm, and the checks of a member
outside every arm (`sync`'s `must_eq`) had a baseline `validate` refused:
C declined them, and C++, Rust and Python reported the baseline. Refusing
the whole struct's baseline undid the checks of members inside arms,
which select their own (`test_two_arms_pinning_one_name_keep_both_checks`),
so `traverse.selected_arm` picks the first case instead, where the member
is in none and zero would be refused; all four checks suites use it.

### 26.1185 `max(A, S) - S` is proved non-negative

The range check reads a size by interval, term by term, so "what the
parent leaves less a field" -- `max(n, 1 + p) - 1 - p` -- read as possibly
negative, and HTTP/2 and pcapng both spelt `max(n - 1 - p, 0)` around the
refusal. `expr._subtracts_a_max_argument` grants the lower bound 0 where the
terms subtracted are exactly one of `max`'s arguments, compared as source
in any order. A proof rather than a widening -- the trap `Interval`'s own
docstring records, an approximation that happens to satisfy the predicate
about to be tested -- so `max(n, p) - q`, one term too many, and `min` are
refused as before. All four read it alike, pinned in
`test_a_max_less_its_argument_is_not_negative`.

### 26.1184 pcapng joins the corpus

pcapng is the capture file Wireshark and tcpdump write by default: blocks
that state their length at both ends, so a file can be walked backwards,
and an Enhanced Packet Block whose options fill what the block's length
leaves after the padded packet. The trailing length is held to the leading
one by a `when`, and the block hands its body the length it leaves as an
argument. editcap's conversion of a classic capture is oracled by tshark,
packet by packet. It needed nothing new, and the readers agreed on it from
the first run: the sizes of 26.1182 and 26.1183 at work.

The options' length is spelt `max(body_length - 20 - padded, 0)` where
`max(body_length, 20 + padded) - 20 - padded` says the same thing: the
range check reads an expression by interval and cannot see that the second
is never negative (26.1182). Two protocols in a day spelt around it, and
26.1185 proves the second form.

### 26.1183 gzip joins the corpus, and the vector suites read an arm

RFC 1952's member wraps the deflate stream under `.gz`, `.tgz` and HTTP's
`Content-Encoding: gzip`: a ten-byte header whose flag bits announce an
extra field, a name and a comment that end at a zero byte, and a header CRC,
then a deflate stream with no length of its own and an eight-byte trailer.
`example/gzip` holds GNU gzip's and CPython's members and one with every
flag written from the RFC, which `gzip -t` accepts; the oracle has gzip
write a named member and inflate it, and zlib inflate the stream situ
places to the same bytes.

What it found:

- **A builder asserted on `max(remaining, 8) - 8`.** An expression over
  `remaining` carries no tree to invert, and the first one in a
  builder-served struct reached an assertion. It is written as the
  caller's bytes and held to the reader's `_len` once the message is
  whole, as RTP's padding is (26.1016).
- **No vector had named a scalar arm.** `header_crc.crc16` was split into
  a variant step and a field step where the arm is read through
  `header_crc_crc16`, and that getter is fallible in C, C++ and Rust,
  since the arm may be absent. `vector_steps` merges an arm whenever one
  follows, and `an_arm` sends it down the fallible path.
- **C compared a run with no fixed count as a number.** The other three
  skip such a run; C called a getter nothing declares. It skips it too.
- **C's vector suite descended into structs that take arguments** --
  HTTP/2's padded payloads, gate g16 -- whose accessors take them as a
  trailing parameter the suite has nothing to pass. Declined, as the run
  is; Rust, C++ and Python carry the arguments in their views.

### 26.1182 HTTP/2 joins the corpus, and an argument may call `max`

RFC 9113's frame is the layer under every browser and gRPC call: a nine-byte
header whose flags choose what wraps the payload -- PADDED a length byte in
front and that many bytes after, PRIORITY five bytes in front of a HEADERS
field block. Each payload struct takes the frame's length and flags as
parameters (0068) and hands what they leave to the struct inside it.
`example/http2` holds curl 8.14.1's client side of a connection (nghttp2
1.64.0) and a padded DATA and a padded, prioritized HEADERS written from the
RFC around curl's own field block, read back by tshark.

What it took, and what it found:

- **An argument may call `max` and `min`** (decision 0068 refused every
  call). "The parent's length less a field, held at zero" --
  `max(length - 1 - pad_length, 0)` -- is how a padded payload hands its
  inner part a length, and sizes have always taken both in every reader.
  A `let` still cannot read a parameter. The range check read
  `max(length, 1 + p) - 1 - p` as possibly negative until 26.1185, so
  the example spells `max(x, 0)`.
- **C's arm accessors over a parameter-switched variant did not compile.**
  The byte-run arms' `_ptr` named `arg_padded` without taking it, the
  validate fit check called them without it, and the extent helper took
  it without reading it; a `when` reading only parameters left `view`
  unused in `_messages`.
- **An arm's extent past the bytes was 0 in C, C++ and Rust** and computed
  in Python, which hands the arm an empty view: a padded HEADERS's length is
  its arguments' alone, read from bytes that have arrived. The three now
  hand the empty view too, except a recursive arm, which would walk to its
  depth cap.
- **C and C++ guarded an extent on bytes no term read.** A struct whose
  lengths are all its arguments' answered its fixed prefix while the
  prefix was missing, where Rust and Python answered the length. The guard
  is kept only where a term reads the message.
- **`required` waited for bytes a parameter does not need.**
  `traverse._fields_end` answered None for any parameter, so a length
  reading only the caller's argument was guarded on the fixed prefix in
  all four; a parameter now ends at byte 0.
- **C read a parameter discriminant as zero before byte 1.** The 26.753
  guard on a discriminant's own bytes was applied to `padded`, which is
  the caller's, so `required` chose the unpadded arm.
- **The builders could write what the reader does not read back.** A
  nested part handed a field the caller supplies, and not measured by it
  alone (SETTINGS is `length / 6` entries), had nothing holding the two
  together; it is declined, by name. A variant switched on a parameter is
  the other half: a builder per arm writes its discriminant and a
  parameter has none to write, so the caller's argument can name another
  arm. Declining that undid MQTT's `publish_body` builders, built that way
  on purpose with the closing validation as the check (26.1022), so it
  stood; the four-builders harness handed the arm's own case. 26.1189
  holds both halves instead.
- **A located arm was framed as bytes in sequence.** Once a sized arm
  could be framed, a variant beside a located arm (`t far at n`) added
  `far`'s size to what follows it; a variant with a located arm keeps the
  extent path in all four.

- **C, C++ and Rust framed no variant holding a sized byte-run arm.**
  `default: u8 other[length]` beside struct arms sent `required` back to
  the extent, where Python frames the arm by its length (26.1052), so the
  four answered differently before the payload arrived. The three now do
  as Python does where the arm's length reads nothing the discriminant's
  guard has not established (`traverse.sized_arm_readable`): their reads
  in `required` are not bounds-checked, and this is where they need none.

`situ_frame_required` joins `READS_LATE`: the variant is guarded on every
byte any arm's arguments read, so the flags byte is awaited for a type
whose arm reads only the length. The builders hold every such arm to the
extent its reader states, and a parameter that chooses an arm to that
arm's case, since 26.1189, which replaced the refusal above.

### 26.1181 WebSocket's length is a marked integer, and the corpus has one

RFC 6455's frame puts seven bits of length beside the mask flag: below 126
the length, 126 a 16-bit one after it, 127 a 64-bit one, shortest form
required. A `let` choosing between arm fields cannot say it -- a variant's
arm is not something an expression reads -- and it needs none: it is
CBOR's head with another table, so `encoding = websocket` is one row in
`ast.MARKED` and in each reader's copy (image code 227, past lebprefix's
221-226). `example/websocket` holds frames the Python `websockets` library
serialized and is oracled against its parser over a stream with all three
forms, masked and not.

- **A marked form's `max_bits` bounds bytes, not bits.** The RFC's "top
  bit MUST be 0" is not refused by `max_bits = 63`, which still allows
  eight bytes; a length with it set is past any frame, so the payload it
  measures is refused instead, which
  `test_a_websocket_length_says_its_own_width` pins. The example says 64.
- **No vector had asserted a varint field.** Rust's vector suite compared
  a `Result` with a number and C++'s called an out-parameter getter with
  none; neither compiled. Both read a varint as the text number's fallible
  getter is read now.
- `situ_frame_required` joins `READS_LATE` beside ISO-BMFF's: seven bytes
  of 0xFF settle a 64-bit length past any frame, and it asks for the
  eighth.

### 26.1180 ISO-BMFF joins the corpus, and a box is an element

MP4's box is the shape most container formats share: a length with two
escapes, `size = 1` for a 64-bit size after the type and `size = 0` for
"to the end of the file". `example/isobmff` holds a file FFmpeg wrote and
the escapes written from ISO/IEC 14496-12, oracled against ffprobe's trace
of the top-level boxes. Adding it found five faults:

- **The four disagreed about the file's run.** `has_element_extent` asked
  whether any arm of an element runs to the frame's end, so a box could
  not be an element: C walked `box boxes[remaining]` and C++, Rust and
  Python declined its count. An element that only sometimes takes the
  rest is the last when it does, and the run ends with it as a run ends
  at its frame; the predicate asks now whether every instance does, the
  shape that makes a run of one (26.907). That one was declined by the
  three and walked by C until 26.1376, which walks it in all four.
- **Python's `[remaining]` length went negative.** A view shorter than the
  bytes before the run read `self._len - start` below zero, so a four-byte
  buffer held one eight-byte box in Python alone. Held at zero, as C's
  `situ_remaining_u32` and Rust's `remaining` hold it.
- **The dissector read a 64-bit size past 2^63 negative.** Lua 5.3's
  integers wrap, so `max(largesize, 16) - 16` came out 0 where the walker
  read the rest. Two words over 2^63 now combine as a float
  (`situ_wide`), inexact and past any frame, which is all a length needs.
- **The C checks placed a located member.** ZIP's directory, `at
  end.cd_offset`, was asserted to start where the end record stops, and
  the call checking it did not compile -- a gate failure on 3b6b1b8a.
  The instance checks walk only members placed after the one before.
- **Python annotated an arm's run `int`.** `u8 data[max(size, 8) - 8]`
  names neither a count nor a size, so `_arm_hint` took it for a scalar
  while the accessor returned the bytes, and the module failed `mypy
  --strict` in gate g14. The hint asks `data_sized`, as `_scalar_arm`
  does: one dispatch spelled in two places.

`required` for `large_body` stays in `READS_LATE`: seven bytes of 0xFF put
its size past any frame, and it asks for the eighth before answering.

### 26.1179 The C walker's arithmetic is exact past INT64_MAX

A program over an unsigned 64-bit field past 2^63 had a whole-program flag
(26.1148): nothing since the load had made a value smaller, so the result
was past any frame. ISO-BMFF's `max(largesize, 16) - 16` goes through two
operations that may shrink a value, so the bits came back and read as a
small length: the C walker accepted a box the C backend and `walk.py`
refuse. Each stack slot now says whether it holds such a value, and every
operation outside a named value's wrapping arithmetic is exact over a sign
and a 64-bit magnitude, saturating high -- `walk.py`'s integers, within
what a program can reach -- which also ends signed overflow in `+`, `-`
and `*`. Found while writing ISO-BMFF (not yet in the corpus);
`test_a_varint_of_a_nested_struct.py`'s `huge` holds it in four backends
and both walkers.

Beside it: a field read at a base -- `FIELD_IN`, `FIELD_AT` -- was read as
raw bits in both walkers, so a `decimal` field's ASCII read as a number.
Both now read it as the struct that owns it, over its own bytes, so digits
are parsed and the lax and domain rules apply as for a field of the frame.
`behind`, `both` and `text` in that test are answered exactly by both
walkers now, where they declined before 26.1178.

### 26.1178 A walker reads a field of a struct placed after a run

The packed image named a nested field with `FIELD_IN`, a placement and a
constant base -- the struct's offset in the frame. ZIP's end record follows
a run of unknown length, so its offset is not a constant, and
`end.total_entries` was "unencodable": the packer left the central
directory's argument out and neither walker could follow it. `FIELD_AT`
(0x1C) carries the member holding the struct beside `FIELD_IN`'s operands;
a walker measures where that member sits and reads at that base plus the
static one. One measured step only -- everything inside the struct must be
static, as `FIELD_IN` already asks -- and only for a program's own field
read; `size`, `offset` and `count` of such a field stay unencodable, having
no operand for it. `example/zip` holds the end record as `end_record end;`
again. Held in `test_a_field_after_a_run_reaches_the_walkers.py`, which
asks both walkers over Info-ZIP's two archives where the directory is and
how long, because the walker comparison over random bytes never meets a
ZIP: dropping the measured offset in either walker fails it.

### 26.1176 Python reads a variant's discriminant once per chain

A variant's length is a conditional chain, one comparison per arm, and in
Python each comparison read the discriminant afresh -- a property that
scans the whitespace before it: json's `value` read `kind` seven times per
measurement, about 200 reads per value over a validate. The outermost
comparison binds it (`(_situ_dN := self.kind) == 123`) and the rest
compare the name; a conditional evaluates its condition before either
branch, so nothing reads the name unbound. A json validate makes 30% fewer
calls. C needed no change: `-O2` merges the reads already (instruction
counts equal with and without a local).

### 26.1175 A recursive struct's nesting is probed once, at the top

Every level of a cycle validated its children through their public
`validate`, which re-ran the `nesting` probe over its subtree; C++ ran it
twice per level. A struct whose cycle states one bound now has a `_below`
check without the probe, and a descending child is checked through it --
the probe at the top bounds every level below. JSON nested six deep:
C 0.40 -> 1.21 MB/s, C++ 0.15 -> 0.83, Rust 0.39 -> 1.13. The record is
`doc/decision/26.1175-a-cycle-is-probed-once.md`; held in
`test_a_cycle_is_probed_once.py`.

### 26.1174 `required` refuses a message nested past its bound

fuzznet (inbox 20261126T1843Z) framed 100000 `[` with json's generated
`value_required` and the process died: framing recursed a call chain per
bracket and only `validate` spent `[depth]`. A recursive struct's
`required` now carries the depth through `descends`, as `nesting` does,
and refuses where `validate` does -- CONSTRAINT past `[depth]`, DEPTH past
a smaller `[limit]` -- handing the refusal up through every level, since
"send more" cannot mend it. Rust's `Framing` gains `Refused(Error)`. The
record, with the extent's "the rest" rule weighed and refused (it stalls a
framer on the parent's closing byte), is
`doc/decision/26.1174-required-refuses-past-the-depth.md`; held in
`test_required_holds_to_its_depth.py`.

### 26.1173 A run of varints has a cursor

26.1172 left a run of varints without `_next`. No consumer schema has one
(census of the generated C, 2026-11-26: 53 walked runs in 83 consumer
schemas, all with cursors), but the formats situ is for are full of them,
and the quadratic loop over `_at` is one no schema can avoid. On the
holder's word, each backend derives it from its varint `_at`; the record
is `doc/decision/26.1173-a-run-of-varints-has-a-cursor.md`, held by the
same test as 26.1172. A run that is a variant's arm still has none, by
choice: a one-member struct around it gives it one today.

### 26.1172 A run has a cursor

0060 left a cursor owed and the holder's; raidcfgd and then fuzznet
(inbox 20261126T1227Z) wrote one by hand. On the holder's word
(2026-11-26) every walked run of structs has `_next(view, &cursor, &out)`
in C and its spelling in C++, Rust and Python, derived from the lines of
the backend's own walking accessor: the k-th call answers what `_at(k - 1)`
answers. The record, with the shapes weighed, is
`doc/decision/26.1172-a-run-has-a-cursor.md`; held in
`test_a_cursor_walks_a_run_as_its_index_does.py`, a differential in each
backend and a count per corpus schema.

### 26.1171 A `when` counts a run's bytes, its terminator not among them

fuzznet (inbox 20261124T1616Z) could not state its remote permit's host
key of exactly 64 digits, nor its group list's names of 1 to 32: `size`
counts a terminator that is there, so 64 digits and a space measure like
65 at the end. `count(key)` of a run of bytes is its content now, in the
four backends and both walkers, and `unique` over a delimited key
compares content in both walkers as the backends did. The record, with
the options weighed, is `doc/decision/26.1171-a-when-counts-a-runs-bytes.md`;
held in `test_a_when_counts_a_runs_bytes.py`, fuzznet's two schemas.

### 26.1170 A rule reads a run's elements

`any`, `all`, `count` and `unique` over a counted or `while` run of
structs, in a `when` (holder, 2026-11-24: "we likely want rules over
lists"). Built in the four backends, both walkers and the dissector;
fuzznet's "none stands alone" agreed with its hand check on a
million values. The record is
`doc/decision/26.1170-a-rule-reads-a-runs-elements.md`; faults found
asking it against fifteen contexts are in `test_a_rule_reads_a_runs_elements.py`.

### 26.1169 A registry names each cell type

fuzznet (inbox 20261123T1218Z) builds its settings table from the
generated registry rows, and an entry's `cell` was a bare number: the
order a type is first used, so two rows swapped renumbered the types and
a consumer mapping the number read a count as text. Each backend now
names every type -- C `SITU_<REGISTRY>_CELL_<TYPE>`, C++ `cell_<type>`,
Rust and Python `CELL_<TYPE>` -- and writes each row's `cell` as the
name. The numbers keep their order, so nothing already mapped moves.
Held in `test_a_registry_names_each_cell_type.py`, a swap of two rows
among them.

### 26.1168 A three-byte tlv length or tag is read whole

C and C++ read a `u24` length prefix or tag as its first byte, where
Rust and Python read three; built in 4cb44215, and found under openmlx4's
report that 26.1167 answers. The walkers' image has no three-byte width,
and both decline such a region.

### 26.1167 A known tlv value holds its type

Moved to `doc/decision/26.1167-a-known-tlv-value-holds-its-type.md`.

### 26.1166 A text number's spelling, rule by rule

Moved to `doc/decision/26.1166-a-text-numbers-spelling-rule-by-rule.md`.

### 26.1165 A field says what time it holds

Moved to `doc/decision/26.1165-a-field-says-what-time-it-holds.md`.

### 26.1164 A sized arm's `[remaining]` run of fixed elements is whole elements

26.1157's open half. A `[remaining]` run of fixed elements wider than a
byte refuses bytes no element accounts for as a struct's own member
(26.736); in an arm of a variant that states its size -- whose frame is
that size -- all four backends and both walkers accepted `body[3]` over
one two-byte pair and a stray byte. `traverse.arm_remaining_strides` names
each such arm with its element's width, and each backend's
`_variant_fits` refuses, under that arm's discriminant test, a size that
is no multiple of it, after the frame check and before any element is
validated; both walkers ask the same in their arm validation. A byte-wide
element divides anything and is not asked. Held in
`test_a_sized_arm_holds_whole_elements.py`, all six on six cases.

### 26.1163 The walkers ask what follows a variant before its nested arm

26.1152's open difference, `edges.hands_on_arms`: where a variant cannot
be measured the four backends hold the fixed members after it to the
frame arm by arm (26.779) before a single nested arm's own check, and
answered BOUNDS where both walkers, validating that arm first, answered
VERSION from an error arm inside it. Both walkers now ask, before
validating a nested struct arm, that the arm plus the fixed members after
the variant fit the frame (`_fixed_tail_bits`, `fixed_tail_bits`, the
image's twin of `traverse.fixed_tail_bytes`); a run in an arm keeps its
own order, elements first. Both differentials on `edges` ran clean for
two minutes each after it. Held in `test_walker_c.py`
(`test_the_tail_after_a_variant_is_asked_before_its_arm`).

### 26.1162 An indexed region is not held to its own reach in the C walker

`make fuzz-walker-c-differ`, sqlite: a leaf page of no cells whose eight
bytes after the header read as one cell -- a sqlite varint ending on its
eighth byte, a payload far past the frame -- was BOUNDS in the C walker
and valid to the readers and `walk.py`. The region's reach, walked over
those bytes, was too wide to count, and the walker's "too wide is past
any frame" branch refused it. An indexed region's elements are where its
table points them and are validated there (26.1143); `walk.py` measures
the region and asks only that the TABLE fit. The C walker now takes an
uncountable reach of an indexed region as nothing and goes on to that
table check, which still refuses a table the page does not hold. Held in
`test_walker_c.py` (`test_an_indexed_region_is_not_held_to_its_own_reach`).

### 26.1161 An arm's fit check in the C walker added its width in 32 bits

`make fuzz-walker-c-differ` over the schemas after `edges`: wasm's
`section` over `ff ff ff ff ff 01` -- an unknown id, so the default arm
`other_body(size = size)`, and `size` a ULEB of 0x1FFFFFFF -- was clean in
the C walker and BOUNDS in the readers and `walk.py`. The arm is
0xFFFFFFF8 bits wide, under 2^32, and `arm_validates` added it to the
arm's offset in 32 bits: the sum wrapped to a few bytes, which fit. The
sizes either side were already refused, which is why nothing had met
it. The check and the frame it sets are worked in 64 bits now, and so is
the last-byte test of an unaligned read, whose guard held the sum to 32
bits and left the rounding to carry it over. Held in `test_walker_c.py`
(`test_an_arm_reaching_past_2_to_the_32_bits_is_past_the_frame`), failing
on the old walker.

### 26.1160 `verify` decodes an `lzma` or `zlib` region and reads what it holds

26.1158's step after. A coded region whose codec is `impl ... extern
"lzma"` or `extern "zlib"` -- decoders Python's own library carries -- at an
offset its struct fixes is decoded by `verify`: the region's bytes to the
end of the view (a stream codec's extent), and a view of the same struct
opened over the struct's bytes before the region followed by the decoded
ones, which is where the generated reader reads a coded region's members
from. Every run of structs inside is walked, each element validated and
its tags checked as anywhere else; bytes the decoder refuses are the
vector's refusal ("its bytes do not decode as `lzma`"). Only where
something inside could be refused -- a struct, a constrained field -- so a
region of bare bytes keeps the verdict it had; any other codec is still
named unread. openmlx4's shape, records in xz inside a struct in a sized
arm, is held in `test_verify_checks_a_tag_wherever_it_is_reached.py`, and
its own fs2, mfa and vpd vectors conform unchanged. Its first version
validated each element the reader counted and never asked whether the run
ends where the decoded stream does; counting stops at an element the
stream cuts short, so NVIDIA's MAP with one record's `nimages` raised --
records walking to byte 79547 of 52552 -- conformed, where the same bytes
stored plain are refused (openmlx4, inbox 20261122T1530Z, tried before
adopting). The reader's own `<run>_fits` is asked now, and a run that
overruns is BOUNDS: "the decoded stream does not hold every declared
element".

### 26.1159 A peek in a struct whose arm may be empty, said in the README

From openmlx4 (inbox 20261122T1430Z), recording its adoption: FS2's image
CRC is `checksum u8 image_crc[2] covers(message) is mlx_crc16 [self_as =
0xFFFF]` (its bb9e202), all nine NVIDIA images conform and a flipped byte
only that CRC covers is a ChecksumError; BOOT3 is described with `peek`
(854bd90). Its first shape, `struct fs2_boot3 { peek u32 first; variant
boot switch (first) { case 1: chain_end ddr; ... default: fs2_boot2 code;
} }`, was refused on an image without a BOOT3 -- "fs2_boot3 needs at least
4 bytes; 0 given" -- and moving the peek and the variant into the
enclosing struct worked. Reproduced: a nested struct's minimum counts its
peek, and where the arm chosen is empty the bytes the peek reads are the
next member's, which the struct does not own. That is 0057's rule (the
peeked bytes are the struct's own), and the refusal stands; the README
now says so beside `peek`, with the fix. Two smaller notes, kept open as
asks rather than built: a `switch` on a peeked ENUM member is refused
(its twelve section types are spelled as numbered cases), and a `case`
takes one value.

### 26.1158 `verify` names a coded region whose contents it did not read

From openmlx4 (inbox 20261122T1445Z): MFA's MAP section, xz-compressed,
holds 174 records; one changed and recompressed still conformed, and
`verify` said nothing. A coded region's members are in its DECODED bytes:
the generated reader leaves decoding to the caller (its accessors over
such a region read the encoded bytes), and `validate` reads none of it.
`verify` now names such a region beside the arrays it already named as
unread -- "coded by `xz`, which `verify` does not decode, so nothing inside
it was read" -- where something inside could be refused (a struct, or a
field with a constraint); a region of bare bytes has nothing to read and
is not named. The summary reads "except inside arrays or coded regions".
Decoding in `verify` followed at once, for the codecs Python carries
(26.1160); this note stays for every other. Held in `test_verify_checks_a_tag_wherever_it_is_reached.py`.

### 26.1157 Python frames a variant that states its size by the size

From openmlx4 (inbox 20261122T1445Z, its MFA TOC): Python's `required`
framed `variant body[size]` through the arm the discriminant selects, so
an arm holding a run of fixed structs needed ONE element and a default
arm took the rest of what had arrived; `verify`, which asks `required`
where the layout ends, called a whole message surplus. C and Rust frame
such a variant by its size, and `_variant_framing` now declines one for
the plain length path, which is `_variant_length`'s `max(0, size)`. Held
in `test_verify_checks_a_tag_wherever_it_is_reached.py`, failing on the
old emitter.

Open beside it, the same message's second finding: a `[remaining]` run of
fixed structs in a sized arm accepts a partial last element -- `body[3]`
over one 2-byte pair and a stray byte -- in all four backends and both
walkers, where the same run as a struct's own last member is refused as
BOUNDS. Made to agree in all six by 26.1164.

### 26.1155 `verify` checks a tag in a run inside an arm, and no parent setter writes an element's member

From openmlx4 (inbox 20261122T1432Z, against 125a832b). VPD's RV checksum
sits in VPD-R's keyword RUN, an arm of a variant that states its size;
26.1111 reached a tag one struct down, behind an arm and along `at` links,
but `verify` drives the generated Python reader, and that has no accessor
for a run of structs in an arm (26.689: `validate` walks it instead), so
RV was named unchecked and a flipped RV byte conformed. The Python reader
now gives such a run -- in an arm of a SIZED variant, whose end is known
without a count -- `<run>_count` and `<run>(index)`, walked as `validate`
walks it, behind the arm's own test; `verify` takes an absent arm's run as
empty, as it takes an absent arm's checker. Its first version read every element's
`_extent`, which a FIXED struct's view does not have, and `verify` raised
AttributeError on openmlx4's MFA TOC -- 24-byte entries in a sized arm --
turning its `make check` red (inbox 20261122T1500Z); a fixed element now
steps by its size. Before pushing a change to what `verify` drives,
openmlx4's own schemas and vectors are run through it. openmlx4's vectors: the good
one conforms, the flipped one is a `ChecksumError` on `vpd_rv.sum`.

Found beside it: Python, C++ and Rust emitted a covered "parent setter"
for a member of a run's ELEMENT, `set_data_fields_keyword`, writing two
bytes at offset 0 -- over `length`. Such a member has one place per
element and none the parent can name; `traverse.inside_a_nested_member`,
which all four backends and the differ ask, compared path prefixes ending
in `fields[]`, which names no member, and let it through. It answers yes
for any path through `[]` now. No corpus schema had one -- the shape is
new -- and C, which skips an element's member in its own emitter, never
emitted it. Held in `test_verify_checks_a_tag_wherever_it_is_reached.py`,
four of whose cases fail on the old code.

### 26.1154 A lone `0` before its delimiter is minimal in the C walker

Found by `make fuzz-walker-c-differ` (26.1152) on its first full pass:
HTTP's `decimal u16 code until " " [minimal]` over `0 ` was refused by
the C walker and accepted by the C reader. Its `[minimal]` check took the
member's span -- the digits and the delimiter -- so the lone zero was two
characters opening with `0`. `walk.digits_of` serves the read and the
check alike; the C walker now has the same, `digit_span` (the scan's
content, then `[trim]`), which the digit read and both minimal checks (a
member's, a variant arm's) ask. Only a lone zero could trip it, which is
why nothing had. Held in `test_walker_c.py`
(`test_a_lone_zero_before_its_delimiter_is_minimal`), failing on the old
walker.

### 26.1152 The C walker against the C reader, coverage-guided

The replays of 26.1148 compared the walkers over the corpus a fuzzer had
kept -- a few hundred inputs a schema -- and still found two faults. `make
fuzz-walker-c-differ` compares every input the fuzzer runs: one libFuzzer
binary per schema (`test/generated/walker_c_differ.{c,py}`) holding the
four-way differential's C driver, its `main` renamed and its output
captured in memory, beside `situ_walk_validate`; each struct whose section
prints a `validate` line is asked of both, and a difference aborts. Not
compared: a struct the reader cannot view, one the walker cannot say
about, a sealed region both say they cannot open (26.1142), and an argued
struct. A copy of the harness with the walker's answer bent aborts at
once, which is what says it compares something. Its first pass stopped
at cpio on a leak in the driver itself -- a schema with nothing to write
never freed its buffer, harmless in a process that exits -- now freed on
both paths in `differ.py`; its second found 26.1154. Its later passes found
26.1156, and one difference left OPEN: `edges`' `hands_on_arms` over
`01 01 01 00 00 a6 01 00 00` -- arm 1's `negotiated` ends on an inner
`default: error`, and the `after` that follows the variant is past the
frame. The four backends answer BOUNDS: where a variant cannot be
measured (an arm holds a run of variable records) they hold the members
after it to the frame arm by arm (26.779), BEFORE a single nested arm's
own check. Both walkers validate that nested arm in member order first
and answer VERSION. Both refuse the message; the order is the
backends', and the walkers follow it since 26.1163.

### 26.1153 A rule over a signed 64-bit let orders signed in the dissector

26.1151 spelled a rule over a 64-bit let in `UInt64`, unsigned only:
`UInt64` orders unsigned, and `when d < k` with `d` an `i64` at -2 would
have read it as 2^64 - 2. Each operand now carries what it may be --
never negative and below 2^63, possibly negative, possibly 2^63 or more
-- and an ordering with a possibly negative side flips the sign bit of
both, which is two's complement order. A possibly negative value against
a possibly huge unsigned one is declined, as no 64-bit order holds both
(the backends refuse the same comparison in a bound, 26.1150); so are a
signed division, remainder or right shift, where Lua's `UInt64` and the
readers part. Held in `test_a_when_may_read_a_let.py`: `x - 5` for x = 3
is below 0, and for x = -2^63 wraps to 2^63 - 5 held to an `i64`, above
both -- the four backends, both walkers and tshark agree on all six
cases, and the tshark one fails on 26.1151's dissector.

### 26.1151 The dissector reads a 64-bit field into a `let`, and a rule over a 64-bit let

From the goal-gap walk at the end of run 13; 0a's open register listed
both as declined, and the last run dropped them for want of a corpus
schema -- a reason about the corpus, not about what a user can do. A
`let` over a field wider than 32 bits was declined because the field read
is a Lua number, a double, inexact past 2^53; such a field of five to
eight whole bytes now reads as two words put together, `UInt64(low,
high)` (`_read_u64`), signed only at 64 bits, where the bits are the
value. And a `when` reading a 64-bit let was a comment, because a
`UInt64` never equals or orders against a Lua number; such a rule is now
spelled whole in `UInt64` (`_rule_wide`) -- every operand a `UInt64`,
`&&`, `||` and `!` over `~= situ_zero64` -- for an unsigned let;
a signed one stays declined, `UInt64` ordering unsigned. Held by hand-
worked values in `test_a_dissector_computes_every_named_value.py`
(x = 2^53 + 1, plus one, is the first sum a double gets wrong) and in
`test_a_when_may_read_a_let.py`, whose `huge` cases the four backends,
both walkers and tshark answer alike; both tshark tests fail on the old
dissector.

### 26.1150 A sibling that shadows an arm is not the arm in `wire --check`

From fuzznet (inbox 20261122T0921Z, against b7f7840c): its
`node/reconcile.situ` had `fzn_reconcile_type type [must_eq = base]`
beside `u64 base [min = 1]`, meaning the arm (8). By 26.1094's rule a
scalar sibling keeps a bare name, so every backend read the field and
refused the bound for comparing a 64-bit unsigned value; `wire` published
`must_eq=base`, and `wire --check` against a contract saying `must_eq = 8`
called the two identical -- 26.1095's arm-by-value comparison mapped the
name to the arm without asking whether a sibling shadowed it. So a schema
passed `wire --check` that did not build, and would, with a `u32` sibling,
have built a check of the field under a contract about the arm. Two
changes: the comparison resolves a bare name to an arm only where no
scalar member of that side's struct has the name, so the pair is now
breaking, as the backends' reading is; and the widening refusal names the
shadowing and the spelling that means the arm (`write kind.base for the
arm`). The rule itself stays: refusing the overlap would reverse
26.1094's "a sibling keeps it", which schemas reading a sibling rely on;
fuzznet now writes `fzn_reconcile_type.base`. Held in
`test_a_wire_bound_by_arm_is_its_value.py` (failing on the old
comparison) and `test_a_shadowed_arm_is_named.py`, in all four backends.

### 26.1149 A variant has no scalar value in the C walker either

Same replay, CBOR: `any_array.form` over `80` read 128 -- the selected
arm's first byte as an integer -- where `walk.read_scalar` refuses a
variant by name ("the arm the discriminant selects is what holds a
value"). The C walker never gained that refusal; `read_deep` now
refuses a member with arm rows as it refuses a run. Held in
`test_walker_c.py` (`test_a_variant_has_no_scalar_value_in_either_walker`).

### 26.1147 A run of structs gains or loses an element

A byte run could be written at a new length (26.1115) and an element of a
run of structs opened and edited (26.1144), but the run could not grow by
an element: no frontend could give a PNG a chunk or take one away. A run
of structs written whole at a new length was refused too, because the
read-back after the splice asked for the run's value and a run of
structs has none -- the walk's extents and the verdict are the whole
answer for it now. `Document.insert(name, n, bytes)` and `remove(name,
n)` splice one element at where the run's walk places element `n`, and
write the run as any run at a new length is written; a run counted in
elements of no one size moves its count by one, a step its bytes alone
could not give, so the splice passes it. A new element's own tags are
then recomputed, as a write to a covered member's are: a PNG chunk's CRC
is read-only, nobody can write one by hand, and the editor keeping it
current when the data grows keeps it current when the chunk arrives.
The CLI takes `--insert NAME:N=HEX` and `--remove NAME:N`, and the Qt
window's Edit menu the same, asked for on the selected run. Its log of
resizes (26.1146) records an element's place rather than the run's, with
the elements' struct: a window on the element where one went in is that
element, now after it, and a window on exactly the element taken out
refuses until reopened -- a run written whole would leave every element
window inside the field, which no frame rule can place. The headless
driver applies its edits in the order given, so a write can follow an
insert. Held in `test/unit/test_a_run_gains_an_element.py` -- a PNG
chunk in and out, a counted run, a run inside a window opened from its
parent (its frame moves by the bytes), and the refusals -- and in the Qt
suite, where the second window's write lands in its own chunk and a
window on a removed chunk refuses.
The curses TUI takes `i` and `x` on a run, asking where and what, and
`--insert`/`--remove` beside `--no-ui`, through the CLI's own
`apply_splices`; a test holds its bytes to the CLI's, and its keys were
driven once through a pseudo-terminal to the same file.

### 26.1146 A window follows a resize made in another

26.1145's refusal, replaced where the move can be followed. Every window
over one document shares a log of the writes that changed the file's
length -- where the field began, where it ended, how far the file grew --
and a window catches up on what it has not seen before it reads or
writes: a frame wholly after the field moves by the growth, one around it
grows by it, one before it stays. That is exact only where the field's
own growth is the file's, so a write is logged as followable only then;
one that also moved a length prefix's width, or a frame that crosses the
field or meets an empty field at its edge (it may be that frame's first
member or its neighbour's), leaves the window refusing until reopened, as
before. A window refreshed by another's write now shows its own member
again rather than whatever sits at its old offset. The headless driver
gained `/FIELD` (open from the first window) and `@N:NAME=` (write in
window N), so the Qt suite holds both cases -- a window on the chunk after
the one grown, and a second window on the same chunk -- each failing on
26.1145's code. The refusing path has no test of its own: no corpus
schema gives the editor a prefix that changes width.

### 26.1145 A window framed before a resize refuses to write

Found walking the goal gap after 26.1141: a run grown in one window moves
every byte after it, and another window still open over part of the file
-- the IEND chunk after a grown `tEXt`, or an enclosing chunk whose length
it grew -- keeps the offset and length it was opened with. Its display is
stale, and a write through it would land in its neighbour's bytes: a
corrupted file, not a stale view. Every window over one document now
shares a count of writes that changed the file's length; the window that
wrote follows its own frame (26.1141) and catches up, and any other
window over PART of the file whose count is behind refuses to write,
saying to reopen it. A window over the whole file is never stale. The
refusal has no automated test: the headless driver edits only the last
window it opens, so two windows' writes cannot be ordered from it; the
Qt suite holds that the writing window's own bookkeeping still lets a
second write through.

### 26.1144 Every frontend opens an element of a run of structs

A run of structs opened as nested was framed whole, and read its first
element: a PNG file's `chunks` gave IHDR, and the `tEXt` after it --
the chunk 26.1141 grows -- was reachable from the command line by
`--offset` alone and from neither window. Each such field now names its
elements (`Field.elements`, `(offset, length)` in the buffer, where the
run's own walk places them), and the JSON's `nested` carries them. The
Qt window opens `--open chunks:1`, and a double click on a run of
several asks which, each named by where it is; the curses TUI asks for
the element's number. And a sized variant whose selected arm is one
struct opens as that arm, framed by the variant -- the shape of a
`[holds]` run -- so a run grown in it moves the arm's count and the
variant's length together. Held in `test/unit/test_a_run_grows_inside_a_window.py`
and `test_the_qt_window_edits_as_the_cli_does.py`, the latter growing the
second chunk's text through the window.

### 26.1143 The C walker does not validate an indexed region as one element

The fuzz corpora replayed through the C walker's verdict against the
Python walker's, every struct of every schema (W2, run 12): one
disagreement, sqlite's `btree_leaf_page` with no cells in eight or nine
bytes -- BOUNDS in the C walker alone. An `indexed` region's
`type_struct` is its ELEMENT's, so the region met every test for "one
nested member" and the C walker validated a `table_leaf_cell` over the
bytes after the table; with nothing after the header that walk failed.
The elements are validated where the table points them
(`indexed_elements_validate`), so the region is no longer taken for a
nested member. An earlier symptom of the same cause, a 16-byte frame
of zero cells, had been answered by skipping the element's minimum
check there. Held in the `empty-table` case of
`test/unit/test_both_walkers_read_what_the_backends_check.py`, which
fails on the old walker; the four backends accept the page.

### 26.1142 What fuzzing the walker found: three bounds and an accepted count

A differential fuzzed coverage-guided over the WALKER (run 12): atheris
instrumenting `walker/`, each input handed to the generated Python
reader's differ driver and to `report.listing`, every line both print
about a member compared, 60 s a schema over all 62. The corpora replayed
before were guided by the generated code and could not reach these.

- `u8 n; decimal u32 count[n]` over `30 30` declares 48 digits, one in
  the frame: `digits_of` sliced the buffer, quietly short past its end,
  and read `count ok=1 value=0` where the four backends and the C walker
  refuse. It refuses a frame short of the digits now.
- wasm's `uleb type_index[count]` under a five-byte count past 32 bits:
  the backends hold every size leaf to 2147483647 (14.2b) and this walk
  did for a run of records, not for a run of varints (34359738367).
- edges' `padded_arm`: `pad_to(4)` as an arm after one byte is three bytes
  at a static offset, and a three-byte frame is short of it -- BOUNDS in
  all four. Both walkers clamped the pad to the frame (26.578's rule, for
  a pad at a DYNAMIC offset, where every backend clamps too) and refused
  the nonzero byte in the two they kept. Both clamp only at a dynamic
  offset now.
- Accepted, not fixed: hpack's `block.fields count` where the run's last
  field opens with an integer cut short at the frame's end. The four
  backends measure that field as the rest of the frame and count it; the
  walk gives it no extent and counts none. A varint is cut short only at
  the frame's end, so the field is the last and the message is refused
  BOUNDS by all five; the count of a run in a refused message is not a
  contract either side owes. The harness skips exactly that case.
- Accepted, not fixed: edges' `sealed_self_sized`, a sealed region sized
  by the varint at the head of its interior. Where that varint is
  overlong, the backends give it width 0 and both walkers its 9 bytes,
  so the tag after the region fits for the one and not the other -- OK
  against BOUNDS, over a region all six say they cannot open. Its size
  is read out of ciphertext as though it were plaintext; neither answer
  is one a reader of sealed bytes can rely on. Found in the second pass;
  the harness skips a struct's verdict where both refuse to open its
  region.

Held in `test/unit/test_the_walk_bounds_what_a_count_declares.py` and the
`static-pad` case of `test_both_walkers_read_what_the_backends_check.py`.
The harness is kept as `make fuzz-walker-differ`
(`test/generated/walker_differ_fuzz.py`), beside `fuzz-python` and, like
it, outside `fuzz`.

### 26.1141 A run grows inside a window opened from its parent

26.1115 refused a shifting write in any window: a parent's lengths would
go stale, and 12.3's invalidation model, which would find them, is not
built. A window opened from its parent now knows the chain
(`Document.parent`, `slot`), and `_resize_through` measures each level as
`_resize` measures one -- the grown member's tail moved by `delta`, every
other member read the same, a level that conformed still conforming --
with nothing or one writable scalar ahead moving at each level. The
fewest fields moved wins; two combinations at that count are refused as
ambiguous. And `open_element` opens element N of a run of structs, which
`open_nested` (the first element only) never reached: a PNG `tEXt` chunk
grown inside the whole file moves the chunk's `length`, recomputes its
CRC, and leaves bytes zlib agrees with. A derived frame that cannot
follow (`invariant total == size(body)`) still refuses the write.

Over the process boundary: the window opens a nested struct as a
`situ-edit --struct --offset --length` of its own, so the CLI takes the
windows it was opened inside as `--within STRUCT:OFFSET:LENGTH`, outermost
first (`open_within` finds each slot by containment), and its JSON says
each one's frame afterwards (`within`). The window passes its chain and
follows its own frame and its chain's from the response, so a second
write lands where the first left the bytes. And a `[holds]` run opens as
the struct it holds, framed by the run, which is 26.1115's other refusal
-- "two fields at once": `outer { u16 len; u8 body[len] [holds = inner];
}` with `inner { u8 n; u8 name[n]; ... }` grows `name` by moving `inner.n`
and `outer.len` both. Not yet: another window open on an enclosing struct
keeps its old length until reopened, and so does one opened on a sibling
after the edit, whose offset moved -- each refused to write until then
(26.1145), and now follows the move (26.1146). Held in
`test/unit/test_a_run_grows_inside_a_window.py` and
`test_the_qt_window_edits_as_the_cli_does.py`.

### 26.1140 The bytes a tag covers are asked of the members in them

Same replay, `packet`: a frame ending where the sealed body ends, with no
room for the tag, covers 4 to 191 -- all in the frame -- and C answered
`tag.covered 4+187` where the walker said `refused`. The check that every
declared length in the span fits (26.1058) walked placement indices
`first..last`, and a region's members are numbered after the struct's own,
so the range ran through packet's own `tag` and asked it to fit. Both
walkers now skip the struct's own members after the span's last own one
-- `last`, or the region holding it. The first version skipped any member
starting at or past the span's end, and the replay's second pass caught
it at once: TCP's options start exactly there and run past the frame,
and are the member 26.1058's check exists for. Held, TCP's case beside
packet's, in `test/unit/test_both_walkers_read_what_the_backends_check.py`.

### 26.1139 A pad at a known offset is checked over all its bytes

Same replay, `test/schema/padded.situ`: `u8 one; pad_to(4); u32 word;`
with `00 00 01 00` -- a nonzero third pad byte, which 0043 makes
`must_be_zero` -- validated clean in all four backends and was refused by
the walker. A static pad was checked as its one-byte element: C's scalar
path loaded byte 1 alone (its comment said a static pad "falls to the
constant path"), and the other three counted one element. And a pad of
NO bytes still read one, the next member's: `u32 a; pad_to(4); u8 b;`
with `b = 5` was refused by all four. C now sends a pad to the run check,
whose `align_up` count is right static or dynamic; Python and C++ route a
static pad there too, and the three count its `size_bits`. Of the corpus
only `padded`'s generated code moves. Held in
`test/unit/test_a_static_pad_is_all_its_bytes.py`, which fails on the old
backends; both walkers were right.

### 26.1138 Both walkers ask a packed-decimal nibble above nine

Same replay, `rtc`: DS1307's `year` holding `0xff`. The four backends'
`validate` asks `bcd_valid` of every BCD member after its enum and before
its bounds; the getter decodes whatever the nibbles hold (26.222), so only
that check can see one above nine. Neither walker asked, and `year` has
no bound, so the reading was clean in both. The Python walk's read is
split so the stored bits are reachable (`_stored_at`, `bcd_valid`); the C
walker re-reads them with the decode off (`bcd_stored_ok`).

### 26.1137 Both walkers trim a delimited text number

Same replay, `json`: `number` is `scaled i64 value before ... [trim]`, and
`\r1`, ` 1` and `1 ` were CONSTRAINT in both walkers where all four
backends read 1. `digits_of` parsed the scan's span untrimmed; the trim
rule lived in `report.py` for the listing alone. It moves to `walk.py`
(`trim_span`, `OWS`, `TRIMMED`) and `digits_of` applies it. The C walker
skipped the image's whitespace table by design ("a member that needs one
is declined where it is reached") and then parsed the digits anyway; it
reads the table now (`whitespace` on the image, `trims`), a member with no
row trimming space and tab as the runtime does.

### 26.1136 The walk's validate state is per thread, and "cannot say" is not a pass

The replay ran six schemas in six threads, and one protobuf message the
walker refuses on its own read as valid there -- not reproducible alone or
in three further threaded runs. `report._validate` kept its depth and its
found-clean set as module globals, the second keyed by neither image nor
buffer, so one thread's walk moved another's depth and could hand it a
struct another schema's walk had found clean. They are a `threading.local`
now, and the clean key names the image and the buffer. Building a
deterministic test found a second fault the first had been hiding behind:
`_arm_validates` returned `_validate(...) or OK`, so an arm the walk
cannot judge -- past its ceiling -- read as a pass (26.1043's rule, which
that line predated). Held in
`test/unit/test_a_walk_in_one_thread_leaves_another_alone.py`: one thread
parked six structs down a CBOR tag chain, a second validating a chain of
two; it fails with the state shared and passed on the old code only
through the `or OK`.

### 26.1135 A varint cut short ahead of a descent is no nesting

Same replay, `cbor`: a lone `d9` is a tag whose head wants two more bytes.
`_len` answers zero for a varint the frame ends inside (26.778), so
`content` was placed at the tag's own start, read as a tag again, and the
nesting probe descended to its cap: all four backends refused one byte as
"nests deeper than the format allows" (CONSTRAINT) where the walker said
BOUNDS. A receiver telling an unfinished message from a malformed one
would have dropped the first. The four-way replay could not see it --
all four agreed. Each probe now returns before a descent that a cut-short
single varint precedes (`traverse.cut_short_ahead`: own members ahead of
it, or of its variant, not `[since]`, not placed by `at`). Of the corpus
only cbor's generated code moves -- `tagged`'s head and `array`'s and
`map`'s counts -- and a 70-deep tag chain is still too deep. Held in
`test/unit/test_a_cut_varint_is_no_nesting.py`, which fails on the old
code in all four.

### 26.1134 The walk gives a padded `minimal` varint no value

The fuzz corpora replayed through the Python walker against C's differ
(run 12): every line both print about a member compared. Bitcoin's
`compact_size` is `minimal`, so `fd f4 00` -- 244 in three bytes -- is
refused by every backend's getter: `_len` answers 3, `_get` refuses, and
the differ prints `input_count len=3 value=0`. The walk's listing read the
transform alone and printed 244; the getter's refusal,
`varint_admissible`, sat beside it unasked. The C walker asks it in its
getter already. 23 of bitcoin's 80 corpus inputs; random draws almost
never put `fd` before a small number, so the walker differential had not
met it. Held in `test/unit/test_a_padded_varint_has_no_value_in_the_walk.py`,
which fails on the old walker.

### 26.1133 The dissector evaluates a `when` that reads a `let`

The four backends and both walkers have read a `let` in a `when` since
26.1102; the dissector wrote such a rule out as a comment, with the wrong
reason ("its discriminant is not one this dissector can read") -- in the
corpus, `edges`' `let_rule_too_big`. It now hands the rule each let below
64 bits as the Lua number its row already shows: `_let_value`'s exact
arithmetic, or `_let_wide`'s `UInt64` held to the width and turned back by
`tonumber`, exact below 2^53 and sign-extended. A 64-bit let stays a
`UInt64` or `Int64`, which in Lua never equals or orders against a plain
number, so a rule over one is still declined. Of the 60 corpus
dissectors only `edges` moves. Held by tshark in
`test/unit/test_a_when_may_read_a_let.py`, the same eight cases as the
readers, which fails on the old code.

### 26.1132 The Python and Rust harnesses, fuzzed coverage-guided

The holder had atheris and cargo-fuzz installed (2026-11-21), neither
packaged for Debian: `pip install --user --break-system-packages atheris`
(version `3.1.0`), and `cargo install --locked cargo-fuzz --version 0.12.0`, the
newest that builds on Debian's rustc 1.85 (0.13 needs 1.91).

- `make fuzz-python`: per schema, the accessors, `gen-fuzz --target
  python`'s harness and the runtime in a directory of their own, run by
  `test/generated/atheris_fuzz.py` with all three instrumented.
- `make fuzz-rust`: `gen-fuzz --target rust` now puts libFuzzer's entry
  point behind `cfg(fuzzing)`, the flag cargo-fuzz sets, so the generated
  harness is a fuzz target as it stands and still a stdin program under
  plain `rustc`. `test/generated/cargo_fuzz_crate.py` writes one crate of
  62 binaries, rewriting a manifest only when it changes. `-s none`:
  Debian's rustc ships no sanitizer runtimes, these readers are safe Rust
  whose faults are panics and hangs, which libFuzzer reports anyway -- and
  with no sanitizer cargo-fuzz passes no nightly flag. cargo-fuzz links with
  `-Clink-dead-code`, so `edges`' extern codecs are linked from
  `codec_impl.c` as the C suites do.

First runs, 20 s a harness: 62 Python harnesses, 54 million inputs, and 62
Rust, 531 million, no crash, timeout or out-of-memory. Their corpora, with
the C one, replayed through the four-way differential: one split, Rust
alone refusing 9 of ipv6ext's 25 (26.1131). With that fixed, 2997 inputs
from the three corpora over every schema, at most 40 a corpus: the four
agree on all of them.

### 26.1131 A `while` run asks its condition of the element it read

Found by replaying the new atheris corpus for `example/ipv6ext` through
the four-way differential: Rust refused 9 of 25 inputs that C, C++ and
Python accepted. Rust's `_over_fields` read an ENUM field at a fixed
offset from `self.bytes` and swapped in the element's view only where the
offset was dynamic, so the `while` condition of `ext_header chain[] while
(next == 0 || ...)` read the run's first byte for every element: a chain
opening with a destination header never stopped at the header saying
`tcp`, walked to the frame's end and was refused as cut short. The
substitution now applies wherever the read is not of `self`; the comment
beside it already said that was its purpose. Of the 60 corpus schemas only
ipv6ext's Rust output moves. Held by
`test/unit/test_a_while_run_asks_the_element_it_read.py`, which fails on
the old code with Rust's `validate 2`.

### 26.1130 A `--linked` struct nested by extent keeps its builder

Reported by fuzznet (inbox 20261121T1820Z): its cause envelope nests two
`fzn_entry_name_record`s, variable, imported from a unit built under
`fzn_entry_record`. Unlinked, the envelope had a builder; with `--linked
entry_record.situ=fzn_entry_record` it had none -- "whose own bytes do not
state its extent -- situ emits no `_required`" -- though the linked unit
emits exactly that `_required`. fuzznet built the envelope unlinked,
carrying a second copy of the name's checker.

`ident` names a linked type under its unit's prefix only where that unit
declares the whole identifier (so a unit that emits no `_extent` leaves the
importer to emit its own), and the builder asked `frames_itself` of
`ident(prefix, type)` with `_required` appended after -- an identifier no
unit declares, so it fell back to this unit's prefix. `build.struct_ident`
names the nested struct through its `_required`; its `_view` and
`_validate`, which every unit emits for each struct, follow from the same
name. And the CLI's list of refusals read this unit's header alone while
`generate` read it with the linked headers after it, so the two disagreed
about one struct: both read `build.with_linked(header)` now.

Unlinked output is unchanged: with nothing linked, `struct_ident` is
`ident`. Held by
`test/unit/test_an_import_can_be_linked_rather_than_emitted.py`, whose
earlier assertion -- no `pr_card_` in the linked build header -- held as
well for a header with no builder in it; the new test builds a request
through the linked builder, calling `pc_card_required`, and fails on the
old code with fuzznet's message.

### 26.1129 `wire --check` calls BREAKING only what moves a byte or its meaning

Reported by fuzznet (inbox 20261121T2000Z), four contracts it took over a
check that said breaking where no byte moved. Each is now judged as the
narrowing or widening it is; `test/unit/test_the_wire_check_judges_what_moves.py`
holds the six (each fails on the old `wire.py`) and six that must still
break.

- **A struct's last member changing width.** "every later field shifts"
  was said of a member with none after it: `content[remaining]` gaining
  `max 470`, `hops[hop_count]` behind a count gaining `[min = 1, max = 8]`.
  A last member whose new range lies inside the old is `backward` (a new
  receiver may refuse a length an old sender sent), outside it `forward`;
  ranges that move both ways, and widths with no range, stay BREAKING.
- **A byte order the renderer hid.** `_constraints` names `big` only where
  a member's FEWEST bytes pass one, so `hops` going `0..` -> `179..` gained
  `big` -- "nothing -> big; the same bytes now mean something else". Where
  only one side's lower bound could show it, the comparison leaves byte
  order out. The renderer is unchanged: changing it would churn every
  committed contract with a variable member that can be empty.
- **An enum or struct renamed, its lines otherwise identical**, is one
  layout under two names: api-only.
- **A run gaining `[holds = T]` where the other side has the same run as
  plain bytes** is compared line to line -- the run gains `holds`, a
  tightening -- rather than expanded into T's members on one side alone,
  which read as the run removed and T's ten members inserted. Expansion
  through the run (26.1118) still applies where the other side has the
  members inline or holds the run too. **A member whose struct was one
  opaque `u8` run as wide as the struct, now a struct of that width with
  members**, is `backward` (the reverse `forward`), and a `covers` gained
  through such a member is one more thing a new receiver verifies. **A
  struct removed that the old signature only read inside other structs** is
  api-only: what an old peer sends there is judged at those members. One
  read on its own and removed still breaks.

fuzznet's roster bundle, checked against its committed contract from
before ef165855: 14 breaking -> 0 breaking, 5 compatible.

### 26.1128 A `when` compares two byte runs, and refuses a run as a number

Reported by fuzznet (inbox 20261121T1640Z): `when s.old == s.successor
refuse succeeded_by_itself` over two `u8 [32]` keys was accepted and wrote
`_old_get(view) == _successor_get(view)` into C -- a getter only a scalar
has, so the unit did not compile. C++ and Rust likewise; Python compared two
memoryviews and was right by accident, and `s.old == 3` there was a
memoryview against a number, never equal: a refusal that never fired.

**The rule.** `==` and `!=` between two byte runs of the struct's own,
each `u8 [N]` with N a number or a `const`, the same N on both sides, are a
byte comparison. Any other read of a run as a value in a `when` -- against
a number, in arithmetic, ordered, two lengths, a `u16` run, a nested
struct's run -- is refused by `wellformed.check_when_runs`. `size(run)` and
`sum(run)` measure rather than read and stay as they were.

**How each reader does it.** `traverse.run_equalities` takes the
comparison out of the expression whole and leaves a name in its place,
compared with zero -- Rust casts every read to the rule's width and its
`if` takes only a `bool` -- and each renderer supplies that name as one of
its `extra` reads: `situ_bytes_eq` over the two `_ptr`s in C, over the two
spans in C++ (empty on a short view, so nothing is read past it), slice
equality in Rust, `bytes(...)` equality in Python, and in the dissector the
runs' `:raw()` strings -- `uint` reads four bytes, so reading the keys as
numbers was right for four-byte runs and wrong for thirty-two -- guarded by
the packet's length, and a number because no Lua boolean equals one.

**The image does not carry it.** A walker's stack holds numbers and it has
no instruction comparing bytes, so `pack` records the `when` as
unencodable, and a `refuse` so lost marks its struct unvalidatable, as any
expression an image cannot hold does; a walker abstains on it rather than
answering from a word of each key. A `BYTES_EQ` op is the change if a
walker consumer needs the verdict.

Held by `test/unit/test_a_when_compares_two_byte_runs.py`: four backends
on keys that differ only in their last byte (past any word), tshark on the
dissector, the image's coverage, the five refusals; flipping the comparison
fails the four-backend and tshark tests. fuzznet's own succession record
(its chain/succession_record.situ) with the rule added builds
warning-clean in all four.

### 26.1127 At the depth cap an extent answers the rest of its view

Found by libFuzzer on CBOR (run 10). Moved to
`doc/decision/26.1127-the-depth-cap-answers-the-rest.md`.

### 26.1126 A relayed exchange, one id awaited under two keys

fuzznet's sixth network item, built in all four backends. Moved to
`doc/decision/26.1126-a-relayed-exchange.md`.

### 26.1125 The frame's length selects an arm

`variant tail switch (remaining)`, for fuzznet's record one member longer
since a later version (inbox 20261120T2230Z) and NTP's authenticator.
Moved to `doc/decision/26.1125-the-frames-length-selects-an-arm.md`.

### 26.1124 A format says how it is recognised

Moved to `doc/decision/26.1124-a-format-says-how-it-is-recognised.md`.

### 26.1123 One message reassembled from many datagrams

Moved to `doc/decision/26.1123-datagram-reassembly.md`.

### 26.1122 A reply matched only after its tag verifies

Also fuzznet's item 5, the peer in the key (a caller-assigned `peer` beside
the relation's key). Built 2026-11-21 after fuzznet's review, in all four
backends: `[after = REGION]`, the peer as the verifying session, and a
`verify` hook in the event-loop drivers. Moved to `doc/decision/26.1122-a-reply-matched-after-its-tag.md`.

### 26.1121 A message is built around an arm already in its buffer

fuzznet builds each answer twice -- `X_row_build` into one buffer, then
`message_build_X` copying it into a second, about thirty places. A builder
taking a nested struct or an arm's body as bytes copied them with
`memcpy`, which the C standard leaves undefined when the bytes are already
where they go, so building the row at its place in the message was not
allowed. C's builders now put caller-supplied bytes with `situ_put`
(emitted once per build header, guarded): `memmove`, and nothing when the
source is the destination; C++'s the same inline. So: build the row at the
arm's offset in the message buffer, then the message around it -- one
buffer, no copy, the same bytes (`test_a_message_is_built_around_its_arm_in_
place.py`, which pins the result: no sanitizer here reports a `memcpy` onto
its own address, so the undefined case cannot be shown failing). Rust's
borrow rules and Python's `bytes` keep the two-buffer form there. The
caller states the arm's offset; a generated constant for it, where the
offset is static, is the next step if fuzznet wants one. A builder taking
the nested struct's own FIELDS -- what was first scoped -- is not needed
for this and is not built.

### 26.1120 A replay window, stated in the schema

Moved to `doc/decision/26.1120-a-replay-window.md`.

### 26.1119 A run to the end with a `max` is built as one without

`u8 ask[remaining] max 489` had no builder anywhere -- "takes whatever is
left, so its length is the frame's" -- while the same run without `max`
was a plain span, the caller's bytes and a length. fuzznet writes its
local search ask by hand for it. A capped run of BYTES is now that span: the
bound is the view's to state, and every builder validates the finished
message against the view, so a run past `max` is refused there (BOUNDS: the
message would outrun the struct's largest extent) rather than by a second
statement of the bound. A capped run of wider elements is still refused,
as before. All four backends build it (`c` in a two-struct probe: 8 bytes
written, 9 refused, in C and Python); the corpus's one such struct,
`edges.situ`'s `content[remaining] max 470`, is now among those the four
builders are held to agree on.

### 26.1118 The wire check reads through a run that holds a struct

fuzznet replaced fourteen fields with a run holding a struct of exactly
those fields -- no byte moved -- and `situc wire --check` reported fourteen
BREAKING removals, comparing member lines by name. Both signatures are now
compared with each `holds = T` run expanded into T's member lines at the
run's offset (`wire._through_holds`), so that change reads as API-only. The
run's own bound stays as a line, `tail holds: ask 0..489`, so dropping or
raising `max` -- a wider message -- is named as itself, backward-compatible
only, rather than lost among fourteen. A held member of another width is
still a break. `test_the_wire_check_reads_through_holds.py`.

**Only where the run IS the struct** (fuzznet, inbox 20261120T2010Z): a
run sized by a field -- `u8 signer[signer_len] [holds = device]`, a
32-byte struct in a run of up to 65535 -- was spliced the same way, its
members lined up against the fields after the run, so `signer` read as
narrowed to 32 and `sig` as 64 -> 32 where no byte had moved; fuzznet's
contract, written from `situc map`, disagreed with the check. A run is
expanded now only where no field decides its extent (a `[remaining]`
tail) or it is exactly the struct's size; otherwise it keeps its line and
the gained `holds` is reported as itself. ~~fuzznet agreed it is breaking
(inbox 20261120T2050Z)~~ -- its reason, that validate now refuses bytes the
old reader took, is a tightening, and that is what it is reported as since
fuzznet asked what a peer misreads (inbox 20261121T0400Z): backward-only
gained, forward-only dropped, as a `max`.

### 26.1116 A display reads member by member

The editor read values through `owned.decode`, which is whole-or-nothing --
right for an owned value -- and took its refusal as nothing at all, so one
`u16 w[n]` made every row of its struct say "cannot be read".
`walker/owned.py`'s `each` reads member by member with decode's own rule
and shows a run of wider elements as its bytes; the editor uses it. A
shifting write to such a run also tries the sizer moved by whole
ELEMENTS, so `w[n]` grown from two bytes to four moves `n` by one.

### 26.1076 A registry of keyed cells, compiled and walked

Raised by the copyright holder 2026-11-18 and recorded as
`doc/decision/0070-a-registry-of-keyed-cells.md`, `Status: proposed`:
fuzznet's settings registry (`state/schema.h`) is hand-written C because
situ has no construct for keyed, text-valued cells with policy, and the
holder asked for both a compiled reader and a walked one, since a schema
may be edited at runtime in a GUI. 0070 holds the design, the gaps measured
against fuzznet's table, and the steps; 26.1075 is the first gap closed.

### 26.1062 A sum over the message ahead is walked, and refused past the frame

Moved to `doc/decision/26.1062-a-sum-over-the-message-ahead-is-walked.md`.

### 26.1061 A named value splits back into its fields

Moved to `doc/decision/26.1061-a-named-value-splits-back-into-its-fields.md`.

### 26.929 The offset cache counts bits

Moved to `doc/decision/26.929-the-offset-cache-counts-bits.md`.

### 26.928 A pad is part of an element

Moved to `doc/decision/26.928-a-pad-is-part-of-an-element.md`.

### 26.927 A `while` run ends by its rule, or says the frame may end it

Moved to `doc/decision/26.927-a-while-run-ends-by-its-rule.md`.

### 26.926 A run a terminator ends has one

Moved to `doc/decision/26.926-a-run-a-terminator-ends-has-one.md`.

### 26.925 A number can say its own form

Moved to `doc/decision/26.925-a-number-can-say-its-own-form.md`.

### 26.924 A field can count a text number's digits

Moved to `doc/decision/26.924-a-field-can-count-a-text-number-s-digits.md`.

### 26.923 A cut element is not the end of a run

Moved to `doc/decision/26.923-a-cut-element-is-not-the-end-of-a-run.md`.

### 26.922 A number can start inside a byte

Moved to `doc/decision/26.922-a-number-can-start-inside-a-byte.md`.

### 26.921 A first byte can say how wide the number is

Moved to `doc/decision/26.921-a-first-byte-can-say-how-wide-the-number-is.md`.

### 26.920 A header can end in its body's length

Moved to `doc/decision/26.920-a-header-can-end-in-its-body-s-length.md`.

### 26.919 QUIC has an integer of its own

Moved to `doc/decision/26.919-quic-has-an-integer-of-its-own.md`.

### 26.918 A chain of lengths is walked once

Moved to `doc/decision/26.918-a-chain-of-lengths-is-walked-once.md`.

### 26.917 A cpio entry adds up

Moved to `doc/decision/26.917-a-cpio-entry-adds-up.md`.

### 26.916 A field behind a length is read where it is

Moved to `doc/decision/26.916-a-field-behind-a-length-is-read-where-it-is.md`.

### 26.915 A when reads a nested field

Moved to `doc/decision/26.915-a-when-reads-a-nested-field.md`.

### 26.914 A whole DNS message

Moved to `doc/decision/26.914-a-whole-dns-message.md`.

### 26.913 TCP options are records

Moved to `doc/decision/26.913-tcp-options-are-records.md`.

### 26.912 MQTT states its packet identifier

Moved to `doc/decision/26.912-mqtt-states-its-packet-identifier.md`.

### 26.911 A known name is a method on the view

Moved to `doc/decision/26.911-a-known-name-is-a-method.md`.

### 26.910 A table behind a length, and a pad arm in a cycle

Moved to `doc/decision/26.910-a-table-behind-a-length.md`.

### 26.909 Nesting costs no more than its length

Moved to `doc/decision/26.909-nesting-costs-no-more-than-its-length.md`.

### 26.908 Names and shapes that broke one backend alone

Moved to `doc/decision/26.908-names-that-broke-one-backend.md`.

### 26.907 A struct that ends in its frame has a view

Moved to `doc/decision/26.907-a-struct-that-ends-in-its-frame.md`.

### 26.906 The C walker reads a byte-order marker

Moved to `doc/decision/26.906-the-c-walker-reads-a-byte-order-marker.md`.

### 26.905 A value at the frame's end

Moved to `doc/decision/26.905-a-value-at-the-frames-end.md`.

### 26.904 A recursive struct takes arguments

Moved to `doc/decision/26.904-a-recursive-struct-takes-arguments.md`.

### 26.903 Both walkers, on a message nearly right

Moved to `doc/decision/26.903-both-walkers-on-a-near-miss.md`.

### 26.902 A length held by another field's bound

Moved to `doc/decision/26.902-a-length-held-by-a-bound.md`.

### 26.901 A walk reads nothing past its view

Moved to `doc/decision/26.901-a-walk-reads-nothing-past-its-view.md`.

### 26.900 A dissector Wireshark can load

Moved to `doc/decision/26.900-a-dissector-wireshark-can-load.md`.

### 26.899 `popcount` counts a bitmap

Moved to `doc/decision/26.899-popcount-counts-a-bitmap.md`.

### 26.898 A run of bytes holds a struct

Moved to `doc/decision/26.898-a-run-of-bytes-holds-a-struct.md`.

### 26.897 An invariant is a refusal too

Moved to `doc/decision/26.897-an-invariant-is-a-refusal-too.md`.

### 26.896 A size may be what a table of lengths adds up to

Moved to `doc/decision/26.896-a-size-may-be-what-a-table-of-lengths-adds-up-to.md`.

### 26.895 The end of the frame as a delimiter

Moved to `doc/decision/26.895-the-end-of-the-frame-as-a-delimiter.md`.

### 26.894 Fixed members may follow a `[remaining]` run

Moved to `doc/decision/26.894-fixed-members-may-follow-a-remaining-run.md`.

### 26.893 A sum of bytes

Moved to `doc/decision/26.893-a-sum-of-bytes.md`.

### 26.892 A JSON string is a stuffing code

Moved to `doc/decision/26.892-a-json-string-is-a-stuffing-code.md`.

### 26.891 The signature did not say what a checksum computes

Moved to `doc/decision/26.891-the-signature-did-not-say-what-a-checksum-computes.md`.

### 26.890 An augmented CRC is a constant

Moved to `doc/decision/26.890-an-augmented-crc-is-a-constant.md`.

### 26.889 Alignment in the holder's coordinates, and radiotap

Moved to `doc/decision/26.889-alignment-in-the-holder-s-coordinates.md`.

### 26.888 A constant offset from the message

Moved to `doc/decision/26.888-a-constant-offset-from-the-message.md`.

### 26.887 A parameter may be bytes the caller holds

Moved to `doc/decision/26.887-a-parameter-may-be-bytes-the-caller-holds.md`.

### 26.886 A lone value attribute is a size

Moved to `doc/decision/26.886-a-lone-value-attribute-is-a-size.md`.

### 26.885 A scalar arm behind a variable member had no frame check

Moved to `doc/decision/26.885-a-scalar-arm-behind-a-variable-member-had-no-frame-check.md`.

### 26.884 A real PES packet, and two faults it found in the checks

Moved to `doc/decision/26.884-a-real-pes-packet-found-two-faults-in-the-checks.md`.

### 26.883 `default: error` has no builder

It is an arm no message has, and all 12 in the corpus (48 functions over four
languages) were refused on every value the harness tried. `arms` offers it no
more, as 26.874 had already said of a combination. `default: opaque` stays.
230 builders over 34 schemas. The test of a default arm's claimed values had
been riding on one of these, and now holds a real default arm, in `edges`.

### 26.882 A member may take the name of a builtin the builder calls

A member is a builder's parameter, so `u8 len[n]` made every `len(...)` in it
call the bytes it was handed: `TypeError: 'bytes' object is not callable`, and
the struct could not be built in Python at all. 26.879 from the writing side. A
call to a builtin some part names now goes through `situ_builtins`, parsed
rather than matched since `def len(` is an arm's maker. Nothing else moves.
Found by a name sweep over 26.881. `None` in Rust and arms named `situ_arm`,
`situ_tag` or `situ_as` still fail to compile or import, loudly: the first is
below the bar as before, the second the project's own prefix.

### 26.881 Several variants are one builder, taking each arm as a value

Moved to `doc/decision/26.881-several-variants-are-one-builder-taking-each-arm-as-a-value.md`.

### 26.880 A text number's width has to be written

Superseded by 26.924, which builds what this refused.

`decimal u16 code[n]` was accepted and no two readers agreed: C parsed a span of
zero and named a `_len` nothing defined, C++, Rust and Python handed back bytes
and dropped the number, and the walkers took two bytes a digit (hull section 13,
26.616). It is refused now, naming `[3]` and `until ":"`, which both work.

Building it was weighed and left. Each `_fixed_text_number` wires a literal width
through the accessor, its bounds check and its range limit, so the work is four
emitters and their validate paths, then the image, both walkers and the
dissector, with `element_extent` answering one byte for a digit first. What it
buys is hull typing `3:493`, which it frames correctly as an untyped atom
meanwhile. Not blocked on anyone; the first step above is where to start.

### 26.879 A struct named for a builtin the module calls

hull named a struct `bytes`, and `situc verify` died with a TypeError: `class
bytes(View)` rebinds the name for the module, so every `bytes(...)` the emitter
wrote for the builtin built a view. 26.606 could not reproduce it. `_unshadow`
covered annotations; a call needs its shape read, since `bytes(self._msg, at, n)`
is the struct. A struct is built with three arguments, the first a message, in
all 282 corpus calls and in no builtin call, so the calls that mean the builtin
go to an alias. No corpus module changes, `str` and `list` having only ever meant
the struct there. Measured over the 14 builtins a module calls.

### 26.878 The advisor stops calling an 8-bit tag the strongest form

`situc advise` answered "already at the strongest form" for `tag u8[1]`, for a
one-byte nonce, and for a codec stating `nonce_bytes = 12` over a region naming
no nonce. 14.8 listed the first two as gaps, beside a claim that `[nonce]` is
accepted, which it is not. Three rows close them: `widen-a-short-tag`,
`widen-a-short-nonce`, `name-the-nonce`.

They are advice and not refusals, for two reasons. A nonce the caller derives is
real, TLS 1.3 builds its own, and at twelve bytes it has no other spelling
(26.470). And 0038 says silence on a codec's side checks nothing on purpose.

Each speaks only where nothing else has: a width the codec states and
`[truncated]` are left alone. Eight bytes is the line,
being what OSCORE truncates a tag to and what DTLS carries as a nonce, so
neither is told to grow. It is a judgement, not a standard. Over the corpus only
three `edges` tags fire, all four-byte tags on an `authenticated` block with no
codec. The codec's two widths reach the advisor on the sealed placement.

### 26.877 The refusal of `data[size]` says how to write it

Superseded by 26.886: `data[size]` is a size now, and the refusal is gone.

`u32 size; u8 data[size];` is refused: `[size]` is an attribute by 0006, which
reads the closed vocabulary and never a schema's names, and 26.696's test says
so of `u8 b[min]`. That stands, and no parse changes. But the refusal said
"`[size]` means nothing here", which tells an author who wrote a length nothing,
in the commonest shape binary formats have. `check_a_lone_bracket_is_not_a_member`
now names the member and `[(size)]`, which is an expression under 0006 as written
and which all four backends read alike.

It fires only for a value attribute, bare, beside a member of its name. Every
name in `VALUE_ATTRIBUTES` was asked for bare and refused; `[escape]` and the
flags mean something bare and are left alone, so `u8 secret; u8 k [secret];`
keeps its meaning. Nothing in the 46 corpus schemas reaches it.

~~Open, and the holder's because it amends 0006: whether a lone value attribute
should read as a size outright.~~ **Settled by the holder 2026-11-06 (26.886):
it does.** And the cost this paragraph expected was not paid: `u8 x [max];`
with no such member still says the attribute needs a value. This paragraph went
on reading as open after the heading above was marked superseded, and was
reported as an open holder question twice on 2026-11-09 before anybody re-read
26.886; the holder answered it a second time the same day, the same way.

### 26.876 A size read was captured by a local, and a skip hid it

`u16 len; u8 body[len];` behind a variable member emitted `const std::uint32_t
len = ...len()` in C++, and g++ refused it. 26.501 qualified the expression
leaf; `_count_read` spells a plain size separately and stayed bare. It has been
there since 2026-10-25, and `test_a_bound_may_name_an_element`, whose field is
called `len`, reported it only as a skip: twelve call sites turned
`fourway.BuildFailed` into "could not be built here". That exception means a
compiler refused generated code, never that a compiler is missing, so all
twelve now fail, and `test_conventions` refuses a thirteenth.

Naming a member after each of 77 names the emitters declare as locals found this
leaf behind six of them (`len`, `have`, `need`, `pos`, `sink`, `value`), all
clean now. `validate`, `size_min` and `no_check` in C++ and `required` in Rust
still stop at the compiler, which 0062 keeps on purpose.

The style gate copies pass `mypy --strict` since claude-guidelines `eb45d67`,
so the override 26.311 needed is gone and they are checked like any other file.
`make typecheck` was red over the arm tests since 26.874, for an annotation
that still said one arm.

### 26.875 The three builders write wide element runs

Elements wider than a byte are passed as values, and the byte order is the
writer's to apply: a pointer and a count in C++, a slice in Rust, a list in
Python. A count field states how many. 249 builders over 34 schemas. What is
left is argued spans, opaque and hidden reserved runs and varint runs, all
`edges` shapes, and these stay declined by name.

### 26.874 A builder chooses an arm of each variant

A struct with several variants gets a builder per combination, named with its
arms in member order, as one variant gets a builder per arm. `default: error`
has no message to build and joins none. So mqtt's CONNECT is eight builders,
`connect_body_will_present_user_absent_password_absent` and so on, in all four
languages. Two variants on one discriminant are refused, since an arm of one
would decide the other. 243 builders over 33 schemas.

**Superseded by 26.881.** This said the product had not mattered, which was
true of the corpus and not of the language: a flag-gated member is a variant,
and ten of them were 1024 builders and a 9 MB header. The builders are gone and
each arm is a value.

### 26.873 The three builders write a pad

Zeros to the next boundary, measured from the struct's own base, which is
where the cursor counts from. 235 builders over 33 schemas. What is left is
`edges` shapes: wide element runs, argued spans, and hidden and opaque reserved
runs.

### 26.872 A tag sums the pseudo-header it is handed

Moved to `doc/decision/26.872-a-tag-sums-the-pseudo-header-it-is-handed.md`.

### 26.871 The C build collects unused sections

The size rule now asks for `-ffunction-sections -fdata-sections` and
`-Wl,--gc-sections`, as `CFLAGS` and `LDFLAGS` defaults. Measured on
`situ-walk-c`: text 38,761 bytes to 19,833, since `main.c` reaches about half
of `situ_walk.c`. Nothing in `walker` or `runtime/c` is reached by name or
section. `make test-c` passes with the flags, and the collected and whole
binaries printed the same on 168 random messages over 14 schemas. The Python
tests build their own walker and do not take these flags.

### 26.870 The builders write a text number

Moved to `doc/decision/26.870-the-builders-write-a-text-number.md`.

### 26.869 The builders write a varint

Moved to `doc/decision/26.869-the-builders-write-a-varint.md`.

### 26.868 An arm writes its own packed tag

Moved to `doc/decision/26.868-an-arm-writes-its-packed-tag.md`.

### 26.867 The three builders compute a tag

Moved to `doc/decision/26.867-the-builders-compute-a-tag.md`.

### 26.866 The three builders write a delimited run

Moved to `doc/decision/26.866-the-builders-write-a-delimited-run.md`.

### 26.865 The three builders walk a run of structs

Moved to `doc/decision/26.865-the-builders-walk-a-run-of-structs.md`.

### 26.864 A walker asks the marker for a tlv tag or length

Moved to `doc/decision/26.864-a-walker-asks-the-marker-for-a-tlv-number.md`.

### 26.863 A walker does not read a `native` tlv tag or length as big

Moved to `doc/decision/26.863-a-walker-does-not-read-native-as-big.md`.

### 26.862 A nested member is handed over built, and a message reads back

Moved to `doc/decision/26.862-a-nested-member-is-handed-over-built.md`.

### 26.861 The builders write a variant, one arm at a time

Moved to `doc/decision/26.861-the-builders-write-a-variant-one-arm-at-a-time.md`.

### 26.860 The three builders drive from C's plan, and serve runs and size fields

Moved to `doc/decision/26.860-the-three-builders-drive-from-c-s-plan.md`.

### 26.859 An `indexed` region hands each element its arguments

Moved to `doc/decision/26.859-an-indexed-element-takes-its-arguments.md`.

### 26.858 Rung 2 writes in all four, and the four write one message

Moved to `doc/decision/26.858-rung-2-writes-in-all-four.md`.

### 26.857 C's builder and owned form write `native` as the view reads it

Moved to `doc/decision/26.857-a-native-member-is-written-natively.md`.

### 26.856 Six instruments wrong in one session, and the two shapes

Moved to
`doc/decision/26.856-six-instruments-wrong-in-one-session.md`.

### 26.855 Rung 2 writes in Python too, the first increment

Moved to
`doc/decision/26.855-rung-2-writes-in-python-too-the-first-increment.md`.

### 26.854 A rung the ladder promises, and one target has

Moved to
`doc/decision/26.854-a-rung-the-ladder-promises-and-one-target-has.md`.

### 26.853 A pad arm had an accessor that read one byte of it

Moved to
`doc/decision/26.853-a-pad-arm-had-an-accessor-that-read-one-byte-of-it.md`.

### 26.852 The delimited half of a text number arm

Moved to
`doc/decision/26.852-the-delimited-half-of-a-text-number-arm.md`.

### 26.851 A note that printed the whole schema back

Moved to
`doc/decision/26.851-a-note-that-printed-the-whole-schema-back.md`.

### 26.850 A text number in an arm states what nobody enforces

Moved to
`doc/decision/26.850-a-text-number-arm-states-what-nobody-enforces.md`.

### 26.849 The pin a number cannot break, and the buffer that was too small

Moved to
`doc/decision/26.849-the-pin-a-number-cannot-break-and-the-buffer-that-was-too-small.md`.

### 26.848 The placeholder that reached three consumers

Moved to
`doc/decision/26.848-the-placeholder-that-reached-three-consumers.md`.

### 26.847 A fuzz harness that needs no fuzzer

Moved to
`doc/decision/26.847-a-fuzz-harness-that-needs-no-fuzzer.md`.

### 26.846 The fuzz harness was parked on a rule that does not apply

Moved to
`doc/decision/26.846-the-fuzz-harness-was-parked-on-a-rule-that-does-not-apply.md`.

### 26.845 Gen-checks in Rust, and the getter that collapses its inputs

Moved to
`doc/decision/26.845-gen-checks-in-rust-and-the-getter-that-collapses-its-inputs.md`.

### 26.844 Gen-checks in C++, and what the sharing bought

Moved to
`doc/decision/26.844-gen-checks-in-c-plus-plus-and-what-the-sharing-bought.md`.

### 26.843 The ninth kind, and the guard that is its own backup

Moved to
`doc/decision/26.843-the-ninth-kind-and-the-guard-that-is-its-own-backup.md`.

### 26.842 The eighth kind, and the escape hatch that needs no check

Moved to
`doc/decision/26.842-the-eighth-kind-and-the-escape-hatch-that-needs-no-check.md`.

### 26.840 The seventh kind, and the pin a number cannot break

Moved to
`doc/decision/26.840-the-seventh-kind-and-the-pin-a-number-cannot-break.md`.

### 26.839 An arm whose member is anonymous cannot be named

Moved to
`doc/decision/26.839-an-arm-whose-member-is-anonymous-cannot-be-named.md`.

### 26.838 The baseline, and the first check that needs one

Moved to
`doc/decision/26.838-the-baseline-and-the-first-check-that-needs-one.md`.

### 26.837 Two defects in the C walker a seeded sweep never reached

Moved to
`doc/decision/26.837-two-defects-in-the-c-walker-a-seeded-sweep-never-reached.md`.

### 26.836 The walker read a `prefixed(T)` length as a varint

Moved to
`doc/decision/26.836-the-walker-read-a-prefixed-length-as-a-varint.md`.

### 26.835 The map does not say a region's order is in the data

Moved to
`doc/decision/26.835-the-map-does-not-say-a-region-s-order-is-in-the-data.md`.

### 26.830 Situ may carry settled reference data

Raised by the copyright holder 2026-11-03 and recorded as
`doc/decision/0069-situ-may-carry-settled-reference-data.md`, which is
`Status: proposed`: situ could ship very settled, authoritative lists --
country codes, timezones -- the way it already ships codecs, so that a
situ-based protocol evolves by a situ update rather than by every user
updating their software. **Nothing is decided or designed.** The holder
asked for it to be marked and discussed heavily first, and 0069 holds the
questions a discussion would have to settle.

### 26.715 The same width in the other pointer backend

Moved to
`doc/decision/26.715-the-same-width-in-the-other-pointer-backend.md`.

### 26.714 A declared width is not a width the frame has

Moved to
`doc/decision/26.714-a-declared-width-is-not-a-width-the-frame-has.md`.

### 26.713 The fifth family the lesson did not reach

Moved to
`doc/decision/26.713-the-fifth-family-the-lesson-did-not-reach.md`.

### 26.712 Six hundred and forty-three dates

Moved to `doc/decision/26.712-six-hundred-and-forty-three-dates.md`.

### 26.711 A declaration equal to its default was silence

Moved to
`doc/decision/26.711-a-declaration-equal-to-its-default-was-silence.md`.

### 26.710 The one property no kernel could contradict

Moved to
`doc/decision/26.710-the-one-property-no-kernel-could-contradict.md`.

### 26.709 The class moves and the reference did not

Moved to
`doc/decision/26.709-the-class-moves-and-the-reference-did-not.md`.

### 26.708 A covered span that reaches the argument

Moved to
`doc/decision/26.708-a-covered-span-that-reaches-the-argument.md`.

### 26.707 gen-tests was the fifth in the family and did not refuse

Moved to
`doc/decision/26.707-gen-tests-was-the-fifth-in-the-family-and-did-not-refuse.md`.

### 26.706 One spelling for a parameter's argument

Moved to
`doc/decision/26.706-one-spelling-for-a-parameters-argument.md`.

### 26.705 Two name collisions whose fix is a decision

Moved to
`doc/decision/26.705-two-name-collisions-whose-fix-is-a-decision.md`.

### 26.704 Two Python guards matched by a member's own name

Moved to
`doc/decision/26.704-two-python-guards-matched-by-a-members-own-name.md`.

### 26.703 A type name that begins with a runtime name

Moved to
`doc/decision/26.703-a-type-name-that-begins-with-a-runtime-name.md`.

### 26.702 A member name in a comment declared a local

Moved to
`doc/decision/26.702-a-member-name-in-a-comment-declared-a-local.md`.

### 26.701 The C offset cache took no argument tail

Moved to
`doc/decision/26.701-the-c-offset-cache-took-no-argument-tail.md`.

### 26.700 One accessor, two spellings

Moved to `doc/decision/26.700-one-accessor-two-spellings.md`.

### 26.699 `--materialize` had no corpus-wide compile

Moved to
`doc/decision/26.699-materialize-had-no-corpus-wide-compile.md`.

### 26.698 A rewriter's own exceptions, matched by a member

Moved to
`doc/decision/26.698-a-rewriters-own-exceptions-matched-by-a-member.md`.

### 26.697 The offset cache was outside the warnings gate

Moved to
`doc/decision/26.697-the-offset-cache-was-outside-the-warnings-gate.md`.

### 26.696 A member named for a builtin crashed two backends

Moved to
`doc/decision/26.696-a-member-named-for-a-builtin-crashed-two-backends.md`.

### 26.695 Every name the generator declares, swept

Moved to `doc/decision/26.695-every-name-the-generator-declares.md`.

### 26.694 A member named for the view it is read through

Moved to
`doc/decision/26.694-a-member-named-for-the-view-it-is-read-through.md`.

### 26.693 `required` answered from bytes past the frame it named

Moved to
`doc/decision/26.693-required-answered-from-bytes-past-the-frame-it-named.md`.

### 26.692 Three frame layers nothing ever built

Moved to
`doc/decision/26.692-three-frame-layers-nothing-ever-built.md`.

### 26.691 A row stated Bounded for a member with no maximum

Moved to
`doc/decision/26.691-a-row-stated-bounded-for-a-member-with-no-maximum.md`.

### 26.690 A memory-safety closure nobody had tested

Moved to
`doc/decision/26.690-a-memory-safety-closure-nobody-had-tested.md`.

### 26.689 A member after something nobody can measure

Moved to
`doc/decision/26.689-a-member-after-something-nobody-can-measure.md`.

### 26.688 A coded region's extent landed between bytes

Moved to
`doc/decision/26.688-a-coded-regions-extent-landed-between-bytes.md`.

### 26.687 The image did not say what a varint's bytes mean

Moved to
`doc/decision/26.687-the-image-did-not-say-what-a-varints-bytes-mean.md`.

### 26.686 A varint's length answers zero, and `required` read it

Moved to
`doc/decision/26.686-a-varints-length-answers-zero-and-required-read-it.md`.

### 26.685 The framing total was used as the element offset

Moved to
`doc/decision/26.685-the-framing-total-was-used-as-the-element-offset.md`.

### 26.684 `framed` reads an extent, and an extent shrinks

Moved to
`doc/decision/26.684-framed-reads-an-extent-and-an-extent-shrinks.md`.

### 26.683 A run of varints was one varint, in all six readers

Moved to
`doc/decision/26.683-a-run-of-varints-was-one-varint-in-all-six-readers.md`.

### 26.682 A delegated check was found only one component deep

Moved to
`doc/decision/26.682-a-delegated-check-was-found-only-one-component-deep.md`.

### 26.681 A declared cap was not checked after a dynamic member

Moved to
`doc/decision/26.681-a-declared-cap-was-not-checked-after-a-dynamic-member.md`.

### 26.680 A delimited run of records had no span, so a nested one lost an element

Moved to `doc/decision/26.680-a-delimited-run-of-records-had-no-span.md`.

### 26.679 A cycle across an import emitted its call ahead of its declaration

Moved to `doc/decision/26.679-a-cycle-across-an-import-emitted-its-call-ahead-of-its-declaration.md`.

### 26.678 `framed` and `required` read past the buffer

Moved to `doc/decision/26.678-framed-and-required-read-past-the-buffer.md`.

### 26.677 A wider check field lets undeclared bits decide the verdict

Moved to `doc/decision/26.677-a-wider-check-field-lets-undeclared-bits-decide.md`.

### 26.676 `validate` accepts a run the frame cannot hold

Moved to `doc/decision/26.676-validate-accepts-a-run-the-frame-cannot-hold.md`.

### 26.675 `validate()` read past the buffer, and why nothing caught it

Moved to `doc/decision/26.675-validate-read-past-the-buffer-and-why-nothing-caught-it.md`.

### 26.674 A checksum field holds what its code produces

Moved to `doc/decision/0067-a-checksum-field-holds-what-its-code-produces.md`.

### 26.673 A truncated checksum cannot verify, in any of the four backends

Moved to `doc/decision/26.673-a-truncated-checksum-cannot-verify-in-any-backend.md`.

### 26.672 The bills are dated, and the population is nine rather than 63

Moved to `doc/decision/26.672-the-bills-are-dated-and-the-population-is-nine.md`.

### 26.671 A schema's bill is a dated claim about the compiler

Moved to `doc/decision/26.671-a-schema-s-bill-is-a-dated-claim-about-the-compiler.md`.

### 26.670 An escaped span frames, and where decoding would live

Moved to `doc/decision/26.670-an-escaped-span-frames-and-where-decoding-would-live.md`.

### 26.669 A refusal that named one of three spellings

Moved to `doc/decision/26.669-a-refusal-that-named-one-of-three-spellings.md`.

### 26.668 The adopter path is three gates, and none substitutes

Moved to `doc/decision/26.668-the-adopter-path-is-three-gates.md`.

### 26.667 What `at <literal>` is, and the offset axis has no value for it

Moved to `doc/decision/26.667-what-at-a-literal-is-and-the-offset-axis-has-no-value-for-it.md`.

### 26.666 The CoAP example, and the three faults it found

Moved to `doc/decision/26.666-the-coap-example-and-the-three-faults-it-found.md`.

### 26.665 A tlv region had no byte order, and four backends disagreed

Moved to `doc/decision/26.665-a-tlv-region-had-no-byte-order-and-four-backends-disagreed.md`.

### 26.664 A `u8` tag is read as a ten-byte varint

Moved to `doc/decision/26.664-a-u8-tag-is-read-as-a-ten-byte-varint.md`.

### 26.663 Two absences, one item, and a sentence nobody read

Moved to `doc/decision/26.663-two-absences-one-item-and-a-sentence-nobody-read.md`.

### 26.662 A matrix the schema states, and an item parked on a wrong premise

Moved to `doc/decision/26.662-a-matrix-the-schema-states-and-an-item-parked-on-a-wrong-premise.md`.

### 26.661 A marker decides the order, and the owned form had baked one

Moved to `doc/decision/26.661-a-marker-decides-the-order-and-the-owned-form-had-baked-one.md`.

### 26.660 The literal-only builder, and a writer that could ship what its reader refuses

Moved to `doc/decision/26.660-the-literal-only-builder-and-a-writer-that-could-ship-what-its-reader-refuses.md`.

### 26.658 The reserved policy, spelled once, and the copy nobody counted

Moved to `doc/decision/26.658-the-reserved-policy-spelled-once-and-the-copy-that-was-not-counted.md`.

### 26.657 The temporary trees, and the policy rather than the sweep

Moved to `doc/decision/26.657-the-temporary-trees-and-the-policy-rather-than-the-sweep.md`.

### 26.656 The move, and three checks that did not cover what I cited

Moved to `doc/decision/26.656-the-move-and-three-checks-that-did-not-cover-what-i-cited.md`.

### 26.655 The cut, pass one: the tool, its proof, and the rate

Moved to `doc/decision/26.655-the-cut-pass-one-the-tool-its-proof-and-the-rate.md`.

### 26.654 A located accessor refuses an offset field the frame cannot reach

Moved to `doc/decision/26.654-a-located-accessor-refuses-an-offset-field-the-frame-cannot-reach.md`.

### 26.653 What the LOCATED probe found: the walker clamped where four refuse

Moved to `doc/decision/26.653-what-the-located-probe-found-the-walker-clamped-where-four-refuse.md`.

### 26.652 The LOCATED probe, and the control that refused to fire

Moved to `doc/decision/26.652-the-located-probe-and-the-control-that-refused-to-fire.md`.

### 26.651 `required` saturates at the type's maximum, and the cast that would have lied

Moved to `doc/decision/26.651-required-saturates-at-the-type-s-maximum-and-the-cast-that-would-have-lied.md`.

### 26.650 The last unclamped sum, and a reachability claim I got wrong twice

Moved to `doc/decision/26.650-the-last-unclamped-sum-and-a-reachability-claim-i-got-wrong-twice.md`.

### 26.649 The walker reports the declared count, and 26.642's blocker was not real

Moved to `doc/decision/26.649-the-walker-reports-the-declared-count-and-26-642-s-blocker-was-not-real.md`.

### 26.648 ~~The gate is red at the tip~~, and one of the twelve is a design question

Moved to `doc/decision/26.648-the-gate-is-red-at-the-tip-and-one-of-the-twelve-is-a-design-question.md`.

### 26.647 Fold: four clamp-once fixes, and the probe that found three

Moved to `doc/decision/26.647-fold-four-clamp-once-fixes-and-the-probe-that-found-three.md`.

### 26.646 Two cells in seventy-five: the probe pays out twice more

Moved to `doc/decision/26.646-two-cells-in-seventy-five-the-probe-pays-out-twice-more.md`.

### 26.645 The clamp on the count path, and the C cast that hid it

Moved to `doc/decision/26.645-the-clamp-on-the-count-path-and-the-c-cast-that-hid-it.md`.

### 26.644 The count disagreement is not a decision: 14.2b already settled it

Moved to `doc/decision/26.644-the-count-disagreement-is-not-a-decision-14-2b-already-settled-it.md`.

### 26.643 The fifth count, and a field read three times before the right question

Moved to `doc/decision/26.643-the-fifth-count-and-a-field-read-three-times-before-the-right-question.md`.

### 26.642 What the walker needs for the fifth count, measured rather than guessed

Moved to `doc/decision/26.642-what-the-walker-needs-for-the-fifth-count-measured-rather-than-guessed.md`.

### 26.641 The probe that found two things and is held back for both

Moved to `doc/decision/26.641-the-probe-that-found-two-things-and-is-held-back-for-both.md`.

### 26.640 The probe list as a partition, and a detector that could not see the exempt case

Moved to `doc/decision/26.640-the-probe-list-as-a-partition-and-a-detector-that-could-not-see-the-exempt-case.md`.

### 26.639 The differential asked a run of structs nothing at all

Moved to `doc/decision/26.639-the-differential-asked-a-run-of-structs-nothing-at-all.md`.

### 26.638 A `remaining` run of fixed elements counted zero, in four backends

Moved to `doc/decision/26.638-a-remaining-run-of-fixed-elements-counted-zero-in-four-backends.md`.

### 26.637 Fold: the sweep command that cannot answer zero, signalled

Moved to `doc/decision/26.637-fold-the-sweep-command-that-cannot-answer-zero-signalled.md`.

### 26.636 Fold: rung 2 writes, 160 to 180 structs, and the lens that replaces guessing

Moved to `doc/decision/26.636-fold-rung-2-writes-160-to-180-structs-and-the-lens-that-replaces-guessing.md`.

### 26.635 The writer over the composition space, and what the readers do there

Moved to `doc/decision/26.635-the-writer-over-the-composition-space-and-what-the-readers-do-there.md`.

### 26.634 A struct argument is the writer's parameter

Moved to `doc/decision/26.634-a-struct-argument-is-the-writer-s-parameter.md`.

### 26.633 A nested struct one byte wide is not a byte run

Moved to `doc/decision/26.633-a-nested-struct-one-byte-wide-is-not-a-byte-run.md`.

### 26.632 Escaping is forced, not invented -- and three copies of one cap

Moved to `doc/decision/26.632-escaping-is-forced-not-invented-and-three-copies-of-one-cap.md`.

### 26.631 Two writing primitives the runtime did not have

Moved to `doc/decision/26.631-two-writing-primitives-the-runtime-did-not-have.md`.

### 26.630 Running a size expression backwards, and the canonical IPv4 header

Moved to `doc/decision/26.630-running-a-size-expression-backwards-and-the-canonical-ipv4-header.md`.

### 26.629 The internet checksums, and a refusal overturned by its own argument

Moved to `doc/decision/26.629-the-internet-checksums-and-a-refusal-overturned-by-its-own-argument.md`.

### 26.628 A reserved region has a content policy, and the writer ignored it

Moved to `doc/decision/26.628-a-reserved-region-has-a-content-policy-and-the-writer-ignored-it.md`.

### 26.627 Elements wider than a byte, and asking what an element IS

Moved to `doc/decision/26.627-elements-wider-than-a-byte-and-asking-what-an-element-is.md`.

### 26.626 A `while` run is proved by the reader's own count, not by its predicate

Moved to `doc/decision/26.626-a-while-run-is-proved-by-the-reader-s-own-count-not-by-its-predicate.md`.

### 26.625 Every refusal carries a claim, and the gate catches the half that is false

Moved to `doc/decision/26.625-every-refusal-carries-a-claim-and-the-gate-catches-the-half-that-is-false.md`.

### 26.624 `\r\n` is one delimiter, and the control I wrote first tested the bound

Moved to `doc/decision/26.624-r-n-is-one-delimiter-and-the-control-i-wrote-first-tested-the-bound.md`.

### 26.623 A varint, and the fourth time a branch ordered by absence misread a member

Moved to `doc/decision/26.623-a-varint-and-the-fourth-time-a-branch-ordered-by-absence-misread-a-member.md`.

### 26.622 A trailing checksum, computed where the caller has the whole message

Moved to `doc/decision/26.622-a-trailing-checksum-computed-where-the-caller-has-the-whole-message.md`.

### 26.621 The cut has no outlier to lead with, and that decides how it can be done

Moved to `doc/decision/26.621-the-cut-has-no-outlier-to-lead-with-and-that-decides-how-it-can-be-done.md`.

### 26.620 Measuring an element is not validating it

Moved to `doc/decision/26.620-measuring-an-element-is-not-validating-it.md`.

### 26.619 The peek minimum counted peeks the data may never reach

Moved to `doc/decision/26.619-the-peek-minimum-counted-peeks-the-data-may-never-reach.md`.

### 26.618 A byte several members share is written once, and refused when it cannot hold them

Moved to `doc/decision/26.618-a-byte-several-members-share-is-written-once-and-refused-when-it-cannot-hold-them.md`.

### 26.617 A variant is one builder per arm, and the arm says which it is

Moved to `doc/decision/26.617-a-variant-is-one-builder-per-arm-and-the-arm-says-which-it-is.md`.

### 26.616 hull's findings 13 to 15, verified: one fixed, two measured and left

Moved to `doc/decision/26.616-hull-s-findings-13-to-15-verified-one-fixed-two-measured-and-left.md`.

### 26.615 A run of structs is one walk, and the deferral that said otherwise

Moved to `doc/decision/26.615-a-run-of-structs-is-one-walk-and-the-deferral-that-said-otherwise.md`.

### 26.614 A nested struct is written as bytes, and asked its own extent

Moved to `doc/decision/26.614-a-nested-struct-is-written-as-bytes-and-asked-its-own-extent.md`.

### 26.613 The frame reader hands out a message its schema forbids

Moved to `doc/decision/26.613-the-frame-reader-hands-out-a-message-its-schema-forbids.md`.

### 26.612 A run ended by its delimiter, and a count that counted the wrong thing

Moved to `doc/decision/26.612-a-run-ended-by-its-delimiter-and-a-count-that-counted-the-wrong-thing.md`.

### 26.611 Digits, and an absence manufactured by the pattern that looked for it

Moved to `doc/decision/26.611-digits-and-an-absence-manufactured-by-the-pattern-that-looked-for-it.md`.

### 26.610 Rung 2 writes: an append-only builder, and what it refuses by name

Moved to `doc/decision/26.610-rung-2-writes-an-append-only-builder-and-what-it-refuses-by-name.md`.

### 26.609 The coverage span moves to `traverse`, and the proof earned its keep twice

Moved to `doc/decision/26.609-the-coverage-span-moves-to-traverse-and-the-proof-earned-its-keep-twice.md`.

### 26.608 This document is 88 per cent log, and that is the number to act on

Moved to `doc/decision/26.608-this-document-is-88-per-cent-log-and-that-is-the-number-to-act-on.md`.

### 26.607 Three reproduced codegen faults, a rung nothing compiles, and 26.604 qualified

Moved to `doc/decision/26.607-three-reproduced-codegen-faults-a-rung-nothing-compiles-and-26-604-qualified.md`.

### 26.606 hull adopted situ and found four faults in situ's own example

Moved to `doc/decision/26.606-hull-adopted-situ-and-found-four-faults-in-situ-s-own-example.md`.

### 26.605 0034's fourth row is answered by two refusals meeting, and nothing said so

Moved to `doc/decision/26.605-0034-s-fourth-row-is-answered-by-two-refusals-meeting-and-nothing-said-so.md`.

### 26.604 Coverage by arithmetic with one term in it

Moved to `doc/decision/26.604-coverage-by-arithmetic-with-one-term-in-it.md`.

### 26.603 The frontend the fix did not reach, warned about in that file's own comment

Moved to `doc/decision/26.603-the-frontend-the-fix-did-not-reach-warned-about-in-that-file-s-own-comment.md`.

### 26.602 Two status documents telling a reader that built features do not exist

Moved to `doc/decision/26.602-two-status-documents-telling-a-reader-that-built-features-do-not-exist.md`.

### 26.601 The other six enums, and a silence that was right for an unwritten reason

Moved to `doc/decision/26.601-the-other-six-enums-and-a-silence-that-was-right-for-an-unwritten-reason.md`.

### 26.600 The other verdict crashed too, and the question asked once instead of four times

Moved to `doc/decision/26.600-the-other-verdict-crashed-too-and-the-question-asked-once-instead-of-four-times.md`.

### 26.599 Three kinds of region read as one, and the interior that is the holder's

Moved to `doc/decision/26.599-three-kinds-of-region-read-as-one-and-the-interior-that-is-the-holder-s.md`.

### 26.598 The argument nobody could supply, and a test that passed for decode's reason

Moved to `doc/decision/26.598-the-argument-nobody-could-supply-and-a-test-that-passed-for-decode-s-reason.md`.

### 26.597 Four of eight kinds, and the allow-list that followed from a short table

Moved to `doc/decision/26.597-four-of-eight-kinds-and-the-allow-list-that-followed-from-a-short-table.md`.

### 26.596 Every schema a compilation read, and the copy of our grammar it retires

Moved to `doc/decision/26.596-every-schema-a-compilation-read-and-the-copy-of-our-grammar-it-retires.md`.

### 26.595 Which arm is present, and the verdict that makes the answer safe

Moved to `doc/decision/26.595-which-arm-is-present-and-the-verdict-that-makes-the-answer-safe.md`.

### 26.594 A predicate built, tested, and called by nothing

Moved to `doc/decision/26.594-a-predicate-built-tested-and-called-by-nothing.md`.

### 26.593 Two generators of checks, and three sabotages that found my tests

Moved to `doc/decision/26.593-two-generators-of-checks-and-three-sabotages-that-found-my-tests.md`.

### 26.592 Two preconditions the compiler keeps and the shipped runtime did not state

Moved to `doc/decision/26.592-two-preconditions-the-compiler-keeps-and-the-shipped-runtime-did-not-state.md`.

### 26.591 A nested write, and two sabotages that proved nothing

Moved to `doc/decision/26.591-a-nested-write-and-two-sabotages-that-proved-nothing.md`.

### 26.590 The write differential's ceiling, and a mechanism that bought 0.3%

Moved to `doc/decision/26.590-the-write-differential-s-ceiling-and-a-mechanism-that-bought-0-3.md`.

### 26.589 Five readers were compared and four writers, and eight probes were wrong

Moved to `doc/decision/26.589-five-readers-were-compared-and-four-writers-and-eight-probes-were-wrong.md`.

### 26.588 A floor decays by exactly as much as the corpus grows

Moved to `doc/decision/26.588-a-floor-decays-by-exactly-as-much-as-the-corpus-grows.md`.

### 26.587 The one declaration keyword no schema exercised

Moved to `doc/decision/26.587-the-one-declaration-keyword-no-schema-exercised.md`.

### 26.586 The editor printed a `[secret]`, and carried no effect axis at all

Moved to `doc/decision/26.586-the-editor-printed-a-secret-and-carried-no-effect-axis-at-all.md`.

### 26.585 A RecursionError on every valid keystore, and the draw that cannot reach it

Moved to `doc/decision/26.585-a-recursionerror-on-every-valid-keystore-and-the-draw-that-cannot-reach-it.md`.

### 26.584 Five values on the mutate axis, and the marker named three

Moved to `doc/decision/26.584-five-values-on-the-mutate-axis-and-the-marker-named-three.md`.

### 26.583 `at expr` is the buffer's zero, and the note that could not be read

Moved to `doc/decision/26.583-at-expr-is-the-buffer-s-zero-and-the-note-that-could-not-be-read.md`.

### 26.582 The window is what the caller gave; the extent is what the struct is

Moved to `doc/decision/26.582-the-window-is-what-the-caller-gave-the-extent-is-what-the-struct-is.md`.

### 26.581 The tool told the reader to do something it did not support

Moved to `doc/decision/26.581-the-tool-told-the-reader-to-do-something-it-did-not-support.md`.

### 26.580 ID3v2.4, and the scalar kind it did not need

Moved to `doc/decision/26.580-id3v2-4-and-the-scalar-kind-it-did-not-need.md`.

### 26.579 situ-edit recomputed no checksum, and said so as though that were 14.1

Moved to `doc/decision/26.579-situ-edit-recomputed-no-checksum-and-said-so-as-though-that-were-14-1.md`.

### 26.578 The draw plants the magics, and the three defects that cost

Moved to `doc/decision/26.578-the-draw-plants-the-magics-and-the-three-defects-that-cost.md`.

### 26.577 A nested struct validated against the parent's frame, not its own extent

Moved to `doc/decision/26.577-a-nested-struct-validated-against-the-parent-s-frame-not-its-own-extent.md`.

### 26.576 The walker ignored a byte-order marker, and every real TIFF read swapped

Moved to `doc/decision/26.576-the-walker-ignored-a-byte-order-marker-and-every-real-tiff-read-swapped.md`.

### 26.575 Three harnesses enumerated the emitter's branches, and it grew one that emits nothing

Moved to `doc/decision/26.575-three-harnesses-enumerated-the-emitter-s-branches-and-it-grew-one-that-emits-nothing.md`.

### 26.574 The four-way comparison was vacuous, and a test said so

Moved to `doc/decision/26.574-the-four-way-comparison-was-vacuous-and-a-test-said-so.md`.

### 26.573 A consumer's name, attributed to the wrong owner

Moved to `doc/decision/26.573-a-consumer-s-name-attributed-to-the-wrong-owner.md`.

### 26.572 A `_ptr` that returned an offset, and the proxy that hid it

Moved to `doc/decision/26.572-a-ptr-that-returned-an-offset-and-the-proxy-that-hid-it.md`.

### 26.571 A sealed interior reachable without the gate, in three member kinds

Moved to `doc/decision/26.571-a-sealed-interior-reachable-without-the-gate-in-three-member-kinds.md`.

### 26.570 A length only a transform can produce, and the three branches 26.440 did not reach

Moved to `doc/decision/26.570-a-length-only-a-transform-can-produce-and-the-three-branches-26-440-did-not-reach.md`.

### 26.569 a member named `at` made the Python module unusable

Moved to `doc/decision/26.569-a-member-named-at-made-the-python-module-unusable.md`.

### 26.568 `import` had no corpus schema, and three shapes were why

Moved to `doc/decision/26.568-import-had-no-corpus-schema-and-three-shapes-were-why.md`.

### 26.567 A test named `every declaration keyword` named 22 of 23

Moved to `doc/decision/26.567-a-test-named-every-declaration-keyword-named-22-of-23.md`.

### 26.566 The same sweep, three backends it had not read

Moved to `doc/decision/26.566-the-same-sweep-three-backends-it-had-not-read.md`.

### 26.565 Five getters each claiming to be the only one

Moved to `doc/decision/26.565-five-getters-each-claiming-to-be-the-only-one.md`.

### 26.564 `validate` read the inside of a sealed region

Moved to `doc/decision/26.564-validate-read-the-inside-of-a-sealed-region.md`.

### 26.563 A bound the type guaranteed, and the corpus case that decided it

Moved to `doc/decision/26.563-a-bound-the-type-guaranteed-and-the-corpus-case-that-decided-it.md`.

### 26.562 A generated name the runtime already had, and a wrong fix

Moved to `doc/decision/26.562-a-generated-name-the-runtime-already-had-and-a-wrong-fix.md`.

### 26.561 `access=Sequential` names a class and reads like a constant

Moved to `doc/decision/26.561-access-sequential-names-a-class-and-reads-like-a-constant.md`.

### 26.560 Six branches stated the rule and two did not

Moved to `doc/decision/26.560-six-branches-stated-the-rule-and-two-did-not.md`.

### 26.559 `import` resolved names and nothing downstream was told

Moved to `doc/decision/26.559-import-resolved-names-and-nothing-downstream-was-told.md`.

### 26.558 A size bound wider than the type carrying it, in six places

Moved to `doc/decision/26.558-a-size-bound-wider-than-the-type-carrying-it-in-six-places.md`.

### 26.557 A counted run stopped at the buffer and called it complete

Moved to `doc/decision/26.557-a-counted-run-stopped-at-the-buffer-and-called-it-complete.md`.

### 26.556 `required` added a length and wrapped to a smaller answer

Moved to `doc/decision/26.556-required-added-a-length-and-wrapped-to-a-smaller-answer.md`.

### 26.555 An offset chain that re-derived itself, in all four backends

Moved to `doc/decision/26.555-an-offset-chain-that-re-derived-itself-in-all-four-backends.md`.

### 26.554 Three of the four installed programs could not start

Moved to `doc/decision/26.554-three-of-the-four-installed-programs-could-not-start.md`.

### 26.553 Half the reserved policy reached the wire signature

Moved to `doc/decision/26.553-half-the-reserved-policy-reached-the-wire-signature.md`.

### 26.552 The dump prints what it was not taught, and cannot stop

Moved to `doc/decision/26.552-the-dump-prints-what-it-was-not-taught-and-cannot-stop.md`.

### 26.551 The lens swept out: four clean, and my own witness was the wrong one

Moved to `doc/decision/26.551-the-lens-swept-out-four-clean-and-my-own-witness-was-the-wrong-one.md`.

### 26.550 One of the Tlv branch's eight, and seven that needed nothing

Moved to `doc/decision/26.550-one-of-the-tlv-branch-s-eight-and-seven-that-needed-nothing.md`.

### 26.549 Five ways a member changed meaning inside a namespace

Moved to `doc/decision/26.549-five-ways-a-member-changed-meaning-inside-a-namespace.md`.

### 26.548 A refusal that could not fire, and the lens that found it

Moved to `doc/decision/26.548-a-refusal-that-could-not-fire-and-the-lens-that-found-it.md`.

### 26.547 The last five cells, and the instrument's fifth fault

Moved to `doc/decision/26.547-the-last-five-cells-and-the-instrument-s-fifth-fault.md`.

### 26.546 The placement matrix, and an instrument wrong four ways

Moved to `doc/decision/26.546-the-placement-matrix-and-an-instrument-wrong-four-ways.md`.

### 26.545 A numeric bound belongs on a field, derived rather than chosen

Moved to `doc/decision/26.545-a-numeric-bound-belongs-on-a-field-derived-rather-than-chosen.md`.

### 26.544 The construct that could not be added, and the walk that enumerated three of thirteen

Moved to `doc/decision/26.544-the-construct-that-could-not-be-added-and-the-walk-that-enumerated-three-of-thirteen.md`.

### 26.543 The EBNF corpus checker, and nine gaps on its first run

Moved to `doc/decision/26.543-the-ebnf-corpus-checker-and-nine-gaps-on-its-first-run.md`.

### 26.542 Two productions the grammar never learned, and four witnesses that could not see them

Moved to `doc/decision/26.542-two-productions-the-grammar-never-learned-and-four-witnesses-that-could-not-see-them.md`.

### 26.541 The reading was settled; the documents were not

Moved to `doc/decision/26.541-the-reading-was-settled-the-documents-were-not.md`.

### 26.540 The one open item was built 25 days ago, over an empty set

Moved to `doc/decision/26.540-the-one-open-item-was-built-25-days-ago-over-an-empty-set.md`.

### 26.539 A cap on a `remaining` run, and the unit nobody asked about

Moved to `doc/decision/26.539-a-cap-on-a-remaining-run-and-the-unit-nobody-asked-about.md`.

### 26.538 `peek` in the C walker, and the comparison that never ran

Moved to `doc/decision/26.538-peek-in-the-c-walker-and-the-comparison-that-never-ran.md`.

### 26.537 The region's extent, back where the arithmetic is not a partition

Moved to `doc/decision/26.537-the-region-s-extent-back-where-the-arithmetic-is-not-a-partition.md`.

### 26.536 The register's field: built, measured, and not kept

Moved to `doc/decision/26.536-the-register-s-field-built-measured-and-not-kept.md`.

### 26.535 `sealed ... until`, and a trap predicted then hit anyway

Moved to `doc/decision/26.535-sealed-until-and-a-trap-predicted-then-hit-anyway.md`.

### 26.534 The root fix is not implementable, and the tree said so first

Moved to `doc/decision/26.534-the-root-fix-is-not-implementable-and-the-tree-said-so-first.md`.

### 26.533 Three lenses that found nothing, and what that cost to learn

Moved to `doc/decision/26.533-three-lenses-that-found-nothing-and-what-that-cost-to-learn.md`.

### 26.532 Two spellings that agreed, and a red gate read as green

Moved to `doc/decision/26.532-two-spellings-that-agreed-and-a-red-gate-read-as-green.md`.

### 26.531 A different rule, one place over: the own-member predicate

Moved to `doc/decision/26.531-a-different-rule-one-place-over-the-own-member-predicate.md`.

### 26.530 The thirteenth, pointing the other way, in the same module

Moved to `doc/decision/26.530-the-thirteenth-pointing-the-other-way-in-the-same-module.md`.

### 26.529 The twelfth, and this one turned a guard off

Moved to `doc/decision/26.529-the-twelfth-and-this-one-turned-a-guard-off.md`.

### 26.528 The gate found the eleventh instance while being built

Moved to `doc/decision/26.528-the-gate-found-the-eleventh-instance-while-being-built.md`.

### 26.527 The same bare name, and this one reached the wire

Moved to `doc/decision/26.527-the-same-bare-name-and-this-one-reached-the-wire.md`.

### 26.526 Both halves of one question, and a fixture that missed

Moved to `doc/decision/26.526-both-halves-of-one-question-and-a-fixture-that-missed.md`.

### 26.525 The region that opens no namespace, and the row it never had

Moved to `doc/decision/26.525-the-region-that-opens-no-namespace-and-the-row-it-never-had.md`.

### 26.524 Structure, not spelling -- and two more faults under it

Moved to `doc/decision/26.524-structure-not-spelling-and-two-more-faults-under-it.md`.

### 26.523 Two region lookups key on a bare name, and both are wrong

Moved to `doc/decision/26.523-two-region-lookups-key-on-a-bare-name-and-both-are-wrong.md`.

### 26.522 The literal rule emptied the axis, and the exemption existed

Moved to `doc/decision/26.522-the-literal-rule-emptied-the-axis-and-the-exemption-existed.md`.

### 26.521 A version field written into every file and read by nothing

Moved to `doc/decision/26.521-a-version-field-written-into-every-file-and-read-by-nothing.md`.

### 26.520 The third layer of one fact, and the fixture that showed it

Moved to `doc/decision/26.520-the-third-layer-of-one-fact-and-the-fixture-that-showed-it.md`.

### 26.519 The same key, one dict over, and a repair worse than the bug

Moved to `doc/decision/26.519-the-same-key-one-dict-over-and-a-repair-worse-than-the-bug.md`.

### 26.518 The corpus schema hit Lua's ceiling, which nothing had measured

Moved to `doc/decision/26.518-the-corpus-schema-hit-lua-s-ceiling-which-nothing-had-measured.md`.

### 26.517 The third copy of one question, and the order that made it safe

Moved to `doc/decision/26.517-the-third-copy-of-one-question-and-the-order-that-made-it-safe.md`.

### 26.516 The rule, broken three times by the session that wrote it

Moved to `doc/decision/26.516-the-rule-broken-three-times-by-the-session-that-wrote-it.md`.

### 26.515 The corpus schema found a second defect on its way in

Moved to `doc/decision/26.515-the-corpus-schema-found-a-second-defect-on-its-way-in.md`.

### 26.514 The same argument, one list over, three months apart

Moved to `doc/decision/26.514-the-same-argument-one-list-over-three-months-apart.md`.

### 26.513 Thirty-one candidates, seven claims, three that had moved

Moved to `doc/decision/26.513-thirty-one-candidates-seven-claims-three-that-had-moved.md`.

### 26.512 The register named its own method, and it was 23 days old

Moved to `doc/decision/26.512-the-register-named-its-own-method-and-it-was-23-days-old.md`.

### 26.511 The readers took an arm all along; nothing could name one

Moved to `doc/decision/26.511-the-readers-took-an-arm-all-along-nothing-could-name-one.md`.

### 26.510 The reason was a guess, and it read as a decision

Moved to `doc/decision/26.510-the-reason-was-a-guess-and-it-read-as-a-decision.md`.

### 26.509 An intersection is a filter with two directions, and one was argued for

Moved to `doc/decision/26.509-an-intersection-is-a-filter-with-two-directions-and-one-was-argued-for.md`.

### 26.508 One case name, three structs, and two explanations that failed

Moved to `doc/decision/26.508-one-case-name-three-structs-and-two-explanations-that-failed.md`.

### 26.507 Four of six closures sat within three entries of the claim

Moved to `doc/decision/26.507-four-of-six-closures-sat-within-three-entries-of-the-claim.md`.

### 26.506 The three ways to refuse it, and the one where it was already legal

Moved to `doc/decision/26.506-the-three-ways-to-refuse-it-and-the-one-where-it-was-already-legal.md`.

### 26.505 Six open items swept, five of them already closed

Moved to `doc/decision/26.505-six-open-items-swept-five-of-them-already-closed.md`.

### 26.504 A hand-written vector would have agreed with the bug

Moved to `doc/decision/26.504-a-hand-written-vector-would-have-agreed-with-the-bug.md`.

### 26.503 A green suite is not a green gate, and a skip is not a gap

Moved to `doc/decision/26.503-a-green-suite-is-not-a-green-gate-and-a-skip-is-not-a-gap.md`.

### 26.502 Nine corpora, and what committing them found

Moved to `doc/decision/26.502-nine-corpora-and-what-committing-them-found.md`.

### 26.501 Two mechanisms for one problem, composing into a third

Moved to `doc/decision/26.501-two-mechanisms-for-one-problem-composing-into-a-third.md`.

### 26.500 A bound may name an element, and the walkers abstain rather than guess

Moved to `doc/decision/26.500-a-bound-may-name-an-element-and-the-walkers-abstain-rather-than-guess.md`.

### 26.499 C++ is the only backend a local can capture a member in, and a bound found it

Moved to `doc/decision/26.499-c-is-the-only-backend-a-local-can-capture-a-member-in-and-a-bound-found-it.md`.

### 26.498 The log is 85% of the document, and the first measure of it was 30% high

Moved to `doc/decision/26.498-the-log-is-85-of-the-document-and-the-first-measure-of-it-was-30-high.md`.

### 26.497 A subscript is invisible to the walker every gate is built on

Moved to `doc/decision/26.497-a-subscript-is-invisible-to-the-walker-every-gate-is-built-on.md`.

### 26.496 Rust renders Reed-Solomon, and the blocker had already gone

Moved to `doc/decision/26.496-rust-renders-reed-solomon-and-the-blocker-had-already-gone.md`.

### 26.495 Keyword collisions are handled; the lens that found 26.490 is not

Moved to `doc/decision/26.495-keyword-collisions-are-handled-the-lens-that-found-26-490-is-not.md`.

### 26.494 A ranking that had to be total, and was not

Moved to `doc/decision/26.494-a-ranking-that-had-to-be-total-and-was-not.md`.

### 26.491 A line code that declares itself authenticated, and is believed

Moved to `doc/decision/26.491-a-line-code-that-declares-itself-authenticated-and-is-believed.md`.

### 26.492 `seekable = blockwise` does not merely misprice, it crashes

Moved to `doc/decision/26.492-seekable-blockwise-does-not-merely-misprice-it-crashes.md`.

### 26.493 Four axes blind at the default, and the base rates behind them

Moved to `doc/decision/26.493-four-axes-blind-at-the-default-and-the-base-rates-behind-them.md`.

### 26.490 Five ordinary field names produce C++ that does not compile

Moved to `doc/decision/26.490-five-ordinary-field-names-produce-c-that-does-not-compile.md`.

### 26.489 A cross-check that cannot fire on the axis it matters most for

Moved to `doc/decision/26.489-a-cross-check-that-cannot-fire-on-the-axis-it-matters-most-for.md`.

### 26.488 The crash is not C's, and the narrow fix unmasks a worse one

Moved to `doc/decision/26.488-the-crash-is-not-c-s-and-the-narrow-fix-unmasks-a-worse-one.md`.

### 26.487 An image that claimed it could measure what it had not encoded

Moved to `doc/decision/26.487-an-image-that-claimed-it-could-measure-what-it-had-not-encoded.md`.

### 26.486 `at += None;` -- generated C++ that does not compile

Moved to `doc/decision/26.486-at-none-generated-c-that-does-not-compile.md`.

### 26.485 A Python object, shipped in three languages out of four

Moved to `doc/decision/26.485-a-python-object-shipped-in-three-languages-out-of-four.md`.

### 26.484 An enum member inside a size expression, four ways wrong

Moved to `doc/decision/26.484-an-enum-member-inside-a-size-expression-four-ways-wrong.md`.

### 26.483 The contract recorded a spelling, in both directions at once

Moved to `doc/decision/26.483-the-contract-recorded-a-spelling-in-both-directions-at-once.md`.

### 26.482 The encoder's worst case, inverted into a decode buffer

Moved to `doc/decision/26.482-the-encoder-s-worst-case-inverted-into-a-decode-buffer.md`.

### 26.481 Two ordinals a later insertion falsified, and one overclaim

Moved to `doc/decision/26.481-two-ordinals-a-later-insertion-falsified-and-one-overclaim.md`.

### 26.480 An accepted record the tree overruled by building the thing

Moved to `doc/decision/26.480-an-accepted-record-the-tree-overruled-by-building-the-thing.md`.

### 26.479 The floor above the reach, in a line the map publishes

Moved to `doc/decision/26.479-the-floor-above-the-reach-in-a-line-the-map-publishes.md`.

### 26.478 A count that was right twice, over two different populations

Moved to `doc/decision/26.478-a-count-that-was-right-twice-over-two-different-populations.md`.

### 26.477 Three claims in accepted records, corrected the tree's own way

Moved to `doc/decision/26.477-three-claims-in-accepted-records-corrected-the-tree-s-own-way.md`.

### 26.476 The conformance row that promised a test nobody generated

Moved to `doc/decision/26.476-the-conformance-row-that-promised-a-test-nobody-generated.md`.

### 26.475 A derived codec reached the clause that said it could not

Moved to `doc/decision/26.475-a-derived-codec-reached-the-clause-that-said-it-could-not.md`.

### 26.474 The wire signature recorded a spelling, not a value

Moved to `doc/decision/26.474-the-wire-signature-recorded-a-spelling-not-a-value.md`.

### 26.473 One name for two widths, declined

Moved to `doc/decision/26.473-one-name-for-two-widths-declined.md`.

### 26.472 A keyword in no grammar, and the gate that could not see it

Moved to `doc/decision/26.472-a-keyword-in-no-grammar-and-the-gate-that-could-not-see-it.md`.

### 26.471 A counted run of a struct nothing can measure

Moved to `doc/decision/26.471-a-counted-run-of-a-struct-nothing-can-measure.md`.

### 26.470 A gap that had half closed, and an unreachable remedy

Moved to `doc/decision/26.470-a-gap-that-had-half-closed-and-an-unreachable-remedy.md`.

### 26.469 What the Rust port is actually blocked on, measured

Moved to `doc/decision/26.469-what-the-rust-port-is-actually-blocked-on-measured.md`.

### 26.468 The fifth generator, and a recorded gap closed

Moved to `doc/decision/26.468-the-fifth-generator-and-a-recorded-gap-closed.md`.

### 26.467 One obligation, one bit -- and the half-fix that was worse

Moved to `doc/decision/26.467-one-obligation-one-bit-and-the-half-fix-that-was-worse.md`.

### 26.466 A generated check that had never run, and was wrong

Moved to `doc/decision/26.466-a-generated-check-that-had-never-run-and-was-wrong.md`.

### 26.465 The decoder read past its locator, and what found it

Moved to `doc/decision/26.465-the-decoder-read-past-its-locator-and-what-found-it.md`.

### 26.464 The second generator with the same fault

Moved to `doc/decision/26.464-the-second-generator-with-the-same-fault.md`.

### 26.463 A harness that names accessors the backend stopped writing

Moved to `doc/decision/26.463-a-harness-that-names-accessors-the-backend-stopped-writing.md`.

### 26.462 The Reed-Solomon decoder, expressed once

Moved to `doc/decision/26.462-the-reed-solomon-decoder-expressed-once.md`.

### 26.461 The Reed-Solomon derivation moves to where it can be shared

Moved to `doc/decision/26.461-the-reed-solomon-derivation-moves-to-where-it-can-be-shared.md`.

### 26.460 An `authenticated` region has to hold something

Moved to `doc/decision/26.460-an-authenticated-region-has-to-hold-something.md`.

### 26.459 `[nul_terminated]` wants a count the schema states

Moved to `doc/decision/26.459-nul-terminated-wants-a-count-the-schema-states.md`.

### 26.458 An exemption whose reason had stopped being true

Moved to `doc/decision/26.458-an-exemption-whose-reason-had-stopped-being-true.md`.

### 26.457 Reed-Solomon: why the last two are not a re-spelling

Moved to `doc/decision/26.457-reed-solomon-why-the-last-two-are-not-a-re-spelling.md`.

### 26.456 Bit stuffing, and two standards that transmit the other way up

Moved to `doc/decision/26.456-bit-stuffing-and-two-standards-that-transmit-the-other-way-up.md`.

### 26.455 Hamming, the interleaver, and a test no square fixture can fail

Moved to `doc/decision/26.455-hamming-the-interleaver-and-a-test-no-square-fixture-can-fail.md`.

### 26.454 COBS and the escape codes, and a test that ran out of bytes

Moved to `doc/decision/26.454-cobs-and-the-escape-codes-and-a-test-that-ran-out-of-bytes.md`.

### 26.453 The shift-register family, and a filter that hid its own test

Moved to `doc/decision/26.453-the-shift-register-family-and-a-filter-that-hid-its-own-test.md`.

### 26.452 The padded base codes, and two sabotages that proved nothing

Moved to `doc/decision/26.452-the-padded-base-codes-and-two-sabotages-that-proved-nothing.md`.

### 26.451 The table family, in the two backends that declined it

Moved to `doc/decision/26.451-the-table-family-in-the-two-backends-that-declined-it.md`.

### 26.450 What a tag is, as well as whether it is there

Moved to `doc/decision/26.450-what-a-tag-is-as-well-as-whether-it-is-there.md`.

### 26.449 A probe with the right name, asking a different question

Moved to `doc/decision/26.449-a-probe-with-the-right-name-asking-a-different-question.md`.

### 26.448 A tag that could not say what it covered

Moved to `doc/decision/26.448-a-tag-that-could-not-say-what-it-covered.md`.

### 26.447 An encoding nobody checks, in three backends and three ways

Moved to `doc/decision/26.447-an-encoding-nobody-checks-in-three-backends-and-three-ways.md`.

### 26.446 A located member reaches past the frame, in five of six readers

Moved to `doc/decision/26.446-a-located-member-reaches-past-the-frame-in-five-of-six-readers.md`.

### 26.445 A located member joins the offset chain it says it is not in

Moved to `doc/decision/26.445-a-located-member-joins-the-offset-chain-it-says-it-is-not-in.md`.

### 26.444 `before` became `until` inside a variant arm, and nowhere else

Moved to `doc/decision/26.444-before-became-until-inside-a-variant-arm-and-nowhere-else.md`.

### 26.443 The paren depth limit: recorded, NOT fixed, and why

Moved to `doc/decision/26.443-the-paren-depth-limit-recorded-not-fixed-and-why.md`.

### 26.442 A constraint the image cannot carry, and the one description that died

Moved to `doc/decision/26.442-a-constraint-the-image-cannot-carry-and-the-one-description-that-died.md`.

### 26.441 An assert that fired while the question it guards was being answered

Moved to `doc/decision/26.441-an-assert-that-fired-while-the-question-it-guards-was-being-answered.md`.

### 26.440 A sealed region's interior length: a wrong parser, and a traceback beside it

Moved to `doc/decision/26.440-a-sealed-region-s-interior-length-a-wrong-parser-and-a-traceback-beside-it.md`.

### 26.439 A `when` over a member no view can read, in four tracebacks

Moved to `doc/decision/26.439-a-when-over-a-member-no-view-can-read-in-four-tracebacks.md`.

### 26.438 Where a nested tag's dirty bit lives: C says the parent, three say the child

Moved to `doc/decision/26.438-where-a-nested-tag-s-dirty-bit-lives-c-says-the-parent-three-say-the-child.md`.

### 26.437 A self-covered struct nested in another: a traceback, and a wrong dirty bit behind it

Moved to `doc/decision/26.437-a-self-covered-struct-nested-in-another-a-traceback-and-a-wrong-dirty-bit-behind-it.md`.

### 26.436 A resolved decision that one backend of four implements

Moved to `doc/decision/26.436-a-resolved-decision-that-one-backend-of-four-implements.md`.

### 26.435 A four-bit arm, and a layout situ cannot express

Moved to `doc/decision/26.435-a-four-bit-arm-and-a-layout-situ-cannot-express.md`.

### 26.434 The sweep at the root cause: five of six, and `floor()` was wrong

Moved to `doc/decision/26.434-the-sweep-at-the-root-cause-five-of-six-and-floor-was-wrong.md`.

### 26.433 A varint arm: every backend calls an accessor none of them emits

Moved to `doc/decision/26.433-a-varint-arm-every-backend-calls-an-accessor-none-of-them-emits.md`.

### 26.432 The lens from the last bug found two more, and one was a disagreement

Moved to `doc/decision/26.432-the-lens-from-the-last-bug-found-two-more-and-one-was-a-disagreement.md`.

### 26.431 The corpus entry could not be written, and then it found the bug

Moved to `doc/decision/26.431-the-corpus-entry-could-not-be-written-and-then-it-found-the-bug.md`.

### 26.430 The nesting refusal had a hole exactly where an arm goes

Moved to `doc/decision/26.430-the-nesting-refusal-had-a-hole-exactly-where-an-arm-goes.md`.

### 26.429 A struct named `list` broke the module that described it

Moved to `doc/decision/26.429-a-struct-named-list-broke-the-module-that-described-it.md`.

### 26.428 The delimited-run emitter never learned about recursion, in three backends

Moved to `doc/decision/26.428-the-delimited-run-emitter-never-learned-about-recursion-in-three-backends.md`.

### 26.427 S-expressions describe in twenty lines, and an f-expr is not a format

Moved to `doc/decision/26.427-s-expressions-describe-in-twenty-lines-and-an-f-expr-is-not-a-format.md`.

### 26.426 EVERY value constraint on a varint is accepted, promised, and checked by nobody

Moved to `doc/decision/26.426-every-value-constraint-on-a-varint-is-accepted-promised-and-checked-by-nobody.md`.

### 26.424 A `[since]` arm judges a version-1 message by a version-2 rule

Moved to `doc/decision/26.424-a-since-arm-judges-a-version-1-message-by-a-version-2-rule.md`.

### 26.423 A DELIMITED arm answered one byte, and four copies of one right line dropped its checks

Moved to `doc/decision/26.423-a-delimited-arm-answered-one-byte-and-four-copies-of-one-right-line-dropped-its-checks.md`.

### 26.425 The corpus entry caught the walkers lagging, on the first draw

Moved to `doc/decision/26.425-the-corpus-entry-caught-the-walkers-lagging-on-the-first-draw.md`.

### 26.422 A span constraint on a RUN arm: C refuses the wrong messages, the other three refuse nothing

Moved to `doc/decision/26.422-a-span-constraint-on-a-run-arm-c-refuses-the-wrong-messages-the-other-three-refuse-nothing.md`.

### 26.421 The enum arm's membership, and the gap that ran the other way

Moved to `doc/decision/26.421-the-enum-arm-s-membership-and-the-gap-that-ran-the-other-way.md`.

### 26.420 An enum-typed variant arm answers in the enum's type

Moved to `doc/decision/26.420-an-enum-typed-variant-arm-answers-in-the-enum-s-type.md`.

### 26.418 The sixth description, and the pass that was nearly too wide

Moved to `doc/decision/26.418-the-sixth-description-and-the-pass-that-was-nearly-too-wide.md`.

### 26.417 Four descriptions of six, and the differential said so

Moved to `doc/decision/26.417-four-descriptions-of-six-and-the-differential-said-so.md`.

### 26.415 Arm constraints, gated rather than suppressed

Moved to `doc/decision/26.415-arm-constraints-gated-rather-than-suppressed.md`.

### 26.416 The feature's own bounds hazard, in three flavours

Moved to `doc/decision/26.416-the-feature-s-own-bounds-hazard-in-three-flavours.md`.

### 26.414 A constraint on a non-struct variant arm is enforced by nobody

Moved to `doc/decision/26.414-a-constraint-on-a-non-struct-variant-arm-is-enforced-by-nobody.md`.

### 26.413 One line of recursion, six descriptions wrong, no cross-check able to see it

Moved to `doc/decision/26.413-one-line-of-recursion-six-descriptions-wrong-no-cross-check-able-to-see-it.md`.

### 26.412 The C++ backend crashed on a variant arm at a dynamic offset

Moved to `doc/decision/26.412-the-c-backend-crashed-on-a-variant-arm-at-a-dynamic-offset.md`.

### 26.411 A byte-run enum as a variant arm does not compile

Moved to `doc/decision/26.411-a-byte-run-enum-as-a-variant-arm-does-not-compile.md`.

### 26.410 The fourth shape, and why the half-fix had to be reverted first

Moved to `doc/decision/26.410-the-fourth-shape-and-why-the-half-fix-had-to-be-reverted-first.md`.

### 26.409 The construct is in the corpus, and what it took to get there

Moved to `doc/decision/26.409-the-construct-is-in-the-corpus-and-what-it-took-to-get-there.md`.

### 26.405 Three refusals that were never needed, and a tripwire that proved it

Moved to `doc/decision/26.405-three-refusals-that-were-never-needed-and-a-tripwire-that-proved-it.md`.

### 26.406 Two written lists of one fact, and they had already drifted

Moved to `doc/decision/26.406-two-written-lists-of-one-fact-and-they-had-already-drifted.md`.

## 27. Questions, and how they were settled

Recorded rather than resolved. Each needs a decision record before the phase
that depends on it.

**All twelve are settled.** Four were answered by building the thing they were
about, five by a decision record, two by concluding the question was not one,
and one by deciding deliberately not to answer it yet. Where a resolution rests
on something a reader can check, the check is named.

Where settling one produced a rule, the rule lives in the normative section and
this is the pointer: 11 and 12 are stated as language rules in 13.1 and 14.3,
because a reader looking up what may seal a region should not have to find it
in a log of questions.

Kept in full rather than deleted. What a question turned out *not* to be is
often the useful part -- 12 asked about ordering and the ordering was already
fine, while the thing actually broken was two lines away and nobody had asked
about it.

1. ~~**`until`-delimited arrays.**~~ **RESOLVED: the lattice models delimited
   data, and the earlier answer was wrong.** The construct was never the
   question -- that much held. Underneath it was whether the lattice should
   model delimiter-framed data at all, and the position taken was that it
   should not, because "no field has an offset, so `offset`, `access` and
   `address` have nothing to say and eleven of thirteen axes are vacuous".

   That claim was false, and the tree disproved it. A struct of variable-sized
   elements -- where element N cannot be found without walking the N-1 before
   it -- already produced `access=Sequential mutate=Shifting address=Unstable`,
   from a rule whose blame reads "element N cannot be found without walking the
   N-1 elements before it". That sentence was already about delimited data;
   it had been written for something else.

   The stronger argument runs the other way. `canonical` exists to say that
   several byte sequences encode one value, and text is where that is most
   often true. The axis was built for this and had never met the case it fits
   best. See 8.6.1 and `doc/decision/0020-delimited-data.md`.
2. ~~**Multiple tags with nested coverage.**~~ **RESOLVED.** Nested coverage is
   permitted and recomputes innermost first, which is the only order that
   terminates: an outer tag covers the inner tag's own bytes, so writing the
   inner one afterwards would leave the outer one stale again. Innermost is
   narrowest, since coverage is disjoint or nested by 14.1, so the sizes of two
   coverage sets order them. `doc/decision/0011-nested-tag-coverage.md`.
3. ~~**Cross-field invariants.**~~ **RESOLVED: the obligation goes where
   coverage already puts it.** The question was where the maintenance
   obligation lives in the generated API, and the tag machinery had already
   answered it for a harder case. A field a tag covers gets no plain setter;
   it gets `set_x(msg, value)`, which marks the tag stale, and the message
   refuses to be transmittable until it is recomputed (14.2).

   An invariant is that shape exactly. `invariant len == size(payload)` makes
   `len` a derived value; writing `payload` leaves it stale in the same way a
   covered write leaves a tag stale. So a field an invariant reads is covered
   by that invariant, loses its plain setter, and a `recompute` is generated
   beside the ones tags get. Nothing new is needed on the lattice: `auth` is
   already set-valued and already means "these bytes have an obligation
   attached", and the dirty bit is already per-obligation rather than per-tag.

   **Implemented.** `invariant s.total == size(s.hdr) + size(s.body);` is a
   top-level declaration beside `require`. The left side names one field and
   nothing else, because an invariant whose left side were an expression would
   say what must be true without saying which field situ is to maintain -- and
   a checked-but-unmaintained equality is what `require` already is. See 16.1.
4. ~~**Slack tracking.**~~ **RESOLVED.** No field is added to the view. `limit`
   *is* the capacity, established once at acquisition; the used extent is read
   from the data rather than stored a second time, so slack is
   `view.limit - used` and both terms are already available. The consequence to
   hold onto: a sub-view of a variable-length region must be acquired with the
   region's *maximum* extent, or a grow-in-place fails its own bounds check.
   `doc/decision/0008-slack-tracking.md`.
5. ~~**Bit-level offsets in the pin syntax.**~~ **RESOLVED: no.** The guess
   was "probably yes for registers", and building the registers showed
   otherwise. A register's fields are declared in order with their widths, and
   a gap is `reserved uN` -- which says how wide the gap is, carries a
   `[preserve]` or `[must_be_zero]` policy, and is checked by the generated
   validator. `@ 0x14:3` says only where the *next* field starts, so two
   fields can silently overlap and nothing accounts for the bits between.

   The capability map prints `0x06:3` as *output*, which is what the notation
   is good for: reporting a position the solver computed. Accepting it as
   input would be accepting a second, weaker way to say what `reserved`
   already says exactly.
6. ~~**Non-power-of-two integer widths above 8 bits.**~~ **RESOLVED.** A width
   divisible by 8 is a byte-aligned scalar, so `u24` and `u48` are ordinary
   scalars. Every other width is bit packed and may sit at any bit offset, so
   `u12` is legal; because it cannot fit inside one byte it always straddles,
   and the straddle rule of Section 8.2 does the gating rather than a width
   restriction. Section 8.1 amended to state the rule once instead of twice.
   `doc/decision/0005-integer-widths.md`.
7. ~~**Whether `native` endian should be permitted at all.**~~ **RESOLVED.**
   Split into two constructs (Section 8.3): `endian native` for genuinely
   host-order formats, gated behind `[allow_host_dependent]` and non-canonical;
   and `endian_marker` for runtime-resolved byte order, which is
   `CanonicalGiven(marker)` and costs nothing on the offset or size axes.
   `doc/decision/0014-positional-directives.md` carries the harder half of
   it: `native` is resolved by the *C* compiler, not by situc, because the
   machine running the generator is not the machine running the output.
8. ~~**Compact-versus-mutable tension.**~~ **NOT A QUESTION, and it should
   not have been listed as one.** It is the thing situ is for. Compactness
   wants varints, bit packing and elided optionals; every one of them destroys
   a fixed offset; and the whole point of the lattice is that the schema says
   which was chosen and the map says what it cost. There is nothing to decide
   because there is no right answer to decide on -- only a tradeoff to make
   visible per field, which is what the thirteen axes do.

   The varint sub-question was real and is resolved: required (8.1.1), because
   describing protobuf is impossible without them, with `minimal` as the
   canonical-encoding rule and mandatory for `require canonical`.

9. ~~**Kernel pipeline property composition.**~~ **RESOLVED by building it:
   conservatism does not collapse it.** The named case is in
   `std/kernels.situ` and the map prints its answer:

   ```
   codec framed expansion=ratio_exact(2,1) seekable=permuted
                granularity=block deterministic
   ```

   An exact ratio survives three stages, which is the property that matters --
   interior offsets stay a linear function of input offsets, so a field under
   the pipeline keeps a computable position. What the composition *did* need
   was a wider vocabulary rather than weaker rules: the addend and the ratio
   have to travel together, since parity appended before a doubling gets
   doubled. `doc/decision/0016-composed-expansion.md`.
10. ~~**Bit phase in the public API.**~~ **RESOLVED: forbidden at the
   surface**, which was the option the question guessed at. A struct whose
   size is not a whole number of bytes gets no accessors in any backend, and
   `gen-checks` says so in the emitted file rather than skipping quietly:
   `s: not a whole number of bytes, so it has no accessors`.

   **Measured 2026-09-19: only C does this.** C++, Rust and Python emit
   accessors for a sub-byte struct, so the sentence above is true of one
   backend of four. The corpus holds no such struct, which is why no gate
   says so. 26.436 has the measurement and the three ways it could be
   settled; it is not settled here.

   Bit *fields* are another matter and are fully supported: they are read by
   value through a shift and a mask, never by pointer, which is what
   `repr = ValueConverted` on them means. What is refused is a bit-phase
   *boundary* -- a region or struct that starts or ends mid-byte -- because a
   caller has no way to hold one. The layout solver refuses a bit-packed field
   after a dynamically sized member for the same reason, and all four backends
   assert that rule rather than handling it (invariant 12).
11. ~~**Whether tier-2 codecs need a constant-time mode.**~~ **RESOLVED: the
   obligation extends, situ cannot discharge it, so situ refuses.** A table
   indexed by plaintext leaks that plaintext through the cache whether the
   table was written by hand or emitted by situ, and the emitted one is
   table-driven by construction. Whether a constant-time Reed-Solomon is
   realistic turned out not to matter, because situ does not generate one.

   So a codec with a `derived` implementation may not seal a region. Sealing
   takes a tier-1 `extern` implementation, where the timing properties are the
   supplier's to state -- the same move decision 0017 makes about codecs
   generally. `doc/decision/0019-sealing-requires-authentication.md`.
12. ~~**`systematic` and authentication interaction.**~~ **RESOLVED: the
   ordering was already explicit, and the real gap was elsewhere.** Both
   orders are expressible and neither is inferred, because a pipeline says
   which stage runs first: `aead |> rs` is encrypt-then-code and `rs |> aead`
   is code-then-encrypt, and the composed signature differs accordingly.

   What the question did not ask, and what was actually wrong, is that
   `sealed(C)` accepted any codec at all -- including one that authenticates
   nothing. `sealed(crc32)` built, and the stage gate would have handed out
   the interior on a `verified` flag nothing had checked. A codec must declare
   `authenticated` before it may seal.
   `doc/decision/0019-sealing-requires-authentication.md` carries both
   refusals, since this question and 11 turned out to be the same one asked
   from different ends.
## 28. Glossary

| Term | Meaning |
|---|---|
| capability vector | the per-field set of axis values (Section 11.1) |
| frame | a region whose base address is resolved at runtime; interior offsets are static relative to it |
| island of staticness | a fully static struct positioned inside a dynamic frame |
| absolute static | offset known at compile time from message base |
| frame static | offset known at compile time from frame base |
| blame chain | the transitive list of constructs that caused a capability weakening |
| stage | a gate that must be passed before a region's capabilities become available |
| tag dirty | state in which an authentication tag no longer matches its covered bytes |
| property signature | the declared, semantics-free description of a transform |
| capability map | the committed, diffable record of every field's capability vector |
| tier 1 codec | extern; property signature declared and trusted |
| tier 2 codec | derived; implementation generated and properties proven from a kernel description |
| systematic code | one whose input data appears verbatim in the output at computable offsets |
| bit phase | the bit offset of a region boundary within a byte, non-zero for sub-byte codecs |
| canonical given f | exactly one encoding of a value once field f is known, though the format admits more |
| codec signature | the contract: what a codec does conceptually, independent of any implementation |
| impl binding | the association of a signature with a concrete implementation, derived or extern |
| conformance harness | generated property tests that falsify a signature an implementation does not satisfy |
| fidelity report | the importer's enumeration of source constructs it could not represent |
| extent | how many bytes one instance of a struct occupies, read from its own bytes; distinct from its *size*, which is what the layout knows without looking |
| measurable | of a struct: its extent can be computed from its own bytes, so a run of them can be walked and a member after one can be placed |
| walk | traversing a run by adding each element's extent, there being no count to index by |
| wire signature | the committed, diffable record of the byte-level contract; distinct from the capability map, which records cost (19.3) |
| declared weakening | a capability weakening a schema asserts because the layout does not imply it (11.5) |
| located member | one placed where a field says, from the start of the message rather than after the member before it; a reference, contributing nothing to the enclosing extent (9.8) |
| framing | deciding from a prefix whether a whole message is present, and if not how many bytes are needed (20.3) |
| accessor family | one of the ways a schema's bytes can be reached -- zero-copy views, or a materialized parse -- chosen by the consumer rather than the schema (decision 0022) |
| materialized | parsed once into owned storage, trading RAM for random access and cheap editing; the opposite of zero-copy, and worth generating only where the zero-copy vector is weak |

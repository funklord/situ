# Changelog

What a new `situc` changes in the code it generates, for somebody about to
regenerate: values that read differently, messages judged differently, names
and types that moved. Faults that only kept code from compiling, the
generated test suites and the compiler's own tools are summed up at the end
of each section. Why each was done is in `project.md`, under the number.

`situc --version` is a release, `1.02`, or a later build of it, `1.02-001`. A
generated file names it whole, so each numbered `situc` changes the first line
of every file: regenerate when you take one.

## Since 1.27

- An `invariant`'s field that is placed by `at` is refused for an `offset` as
  for a `size`: C did not compile, and C++ and Rust stored it in the wrong
  place (26.2134).
- **Mended: a message could say it may be sent with a tag inside it stale.** A
  struct held in another, where it has no fixed size, marked the same dirty
  bit as its holder's tag or derived field, and finalizing that cleared both.
  A few `..._DIRTY` constants have another value for it (26.2133).
- More than 32 tags and derived fields in one struct are refused: a message
  remembers 32 (26.2133).
- A rule over the elements of a run refuses an element's run of enum values and
  a struct it holds, where C did not compile and Python never held (26.2132).
- **Mended: a table looked up by a comparison**, `few[a + (b == c)]`, in what
  chooses an arm a size reads: Rust did not compile (26.2132).
- **Mended: two checks `gen-checks` wrote that failed on right code**: of a
  struct that switches on what is left of its frame and refuses some
  lengths, and of a field that sizes two runs (26.2131).
- **Mended: a value listed in a `case` that its switch never is**, `case 1, 2`
  of `switch (a > 3)`, compiles in C and C++ with warnings as errors, and a
  `case` of several such values alone is refused (26.2130).
- **A field that sizes or chooses a member is not worked out from that
  member's `size` or `count`**: storing it changed what it was worked out
  from, and the message contradicted itself (26.2129).
- `invariant s.entries == count(s.held)`: how many records a run has is checked
  and recomputed, whatever ends the run. C stored 0 for it (26.2128).
- **Mended: a write through an outer struct** to what a nested struct's
  `invariant` reads marks that field stale, and compiles in C (26.2127).
- An `invariant`'s field behind a member of no fixed size has a recompute,
  which it had at a fixed offset only; a generated C suite did not compile
  for want of it (26.2126).
- **Mended: a recompute wrote past an older message** where the field it
  derives is `[since]` a later version, and a number's bytes into a field of
  digits. Neither has one now. An `invariant` over a run, or whose least value
  its field cannot hold, is refused (26.2126).
- **Changed**: a builder no longer takes the length an `invariant` states; it
  works it out (26.2125).
- **Mended: a recompute cut a length** too great for its field in C, C++ and
  Rust, and marked the message fit to send; Python raised `OverflowError`. The
  field stays stale (26.2125).
- `invariant s.length == size(s)`: a length that counts the whole message is
  checked and recomputed (26.2124).
- A codec in a namespace is named from outside it, `link::cobs`, and a pipeline
  in a namespace finds its stages (26.2123).
- An enum's value that its type cannot hold is refused, and so is a second name
  for one value: neither compiled in C++ and Rust (26.2122).
- `advise` no longer proposes moving a text behind the zero that ends it
  (26.2121).
- A refusal says what situ writes where another language writes this:
  `uint32_t x`, `bit len[4]`, `u8 x if (flag)`, `union { ... }`, `u8 x = 7`
  and some sixty more. That a struct with a `parameter` "cannot be a member
  yet" is no longer said: it has long been able to. `situc decode` and its
  like name the command that does it (26.2120).

## Since 1.26

- New example: D-Bus's message and its header's fields, read as GLib reads them
  and refused where libdbus refuses them (26.2119).
- C casts an enum handed to a narrower parameter, which clang refused under
  `-Wconversion` (26.2119).
- New example: LZ4's frame and the sequences in its blocks, held to liblz4
  (26.2118).
- New example: H.264's byte stream and the messages in it, read as ffmpeg reads
  them (26.2117).
- Mended: a generated suite failed on right code where a delimiter begins with
  a zero byte and is not all zeros, `00 00 01` (26.2117).
- New: `code = emulation`, H.264's, H.265's and H.266's emulation prevention, as
  a stuffing kernel and in `std/kernels.situ` (26.2116).
- New: `encoding = lacing`, a number written as bytes that add up, each 255 but
  the last: the types and sizes of H.264's and H.265's SEI messages, Xiph's
  lacing. An image with one needs a walker of this release (26.2115).
- Generated Python holds a size's numbers by the runtime's `upto`, where it did
  by `min`: mypy took ten minutes over openpgp's, and half a minute now. Take
  the runtime beside a module generated again (26.2113).
- **Mended: a generated suite failed on right code**, in one struct of twenty
  drawn at random: a nested struct whose count is stated as 1 or more, one
  behind a length an argument decides, a later version's member, a run to the
  end of the frame. `gen-checks` stopped with a traceback at an arm sized by a
  field that sizes nothing else (26.2112).
- **Mended: `advise` proposed moving a member behind a variant** whose arm is
  the rest of the frame, which `situc` then refuses (26.2111).
- **Mended: a struct did not build** in any of C, C++, Rust and Python where a
  variant at a stated offset has an arm that runs to a delimiter and two
  lengths are behind it; nor in C++ and Rust where the arm is beside one that
  is a struct (26.2110).
- A size, a place, an argument and a named value read a value another struct
  names where it is an arm's, `v.a.w`, or a run's element's, `r[1].w`, and
  where that value reads one of a struct further down (26.2109).
- A builder takes an `opaque` member's bytes, where a struct with one had no
  builder (26.2108).
- Mended: `required` called a message whole while an arm was still arriving: behind
  a member of a length (C, C++, Rust), and where the arm runs to a delimiter (all
  four). A reader that frames a stream by it was handed part of one (26.2107).
- Mended: `[holds = T]` over a run of a stated length, `u8 m[4] [holds = i]`, did
  not compile in C or C++ and raised in Python. One too short for its struct is
  refused (26.2106).
- Mended: `dump-ast --format source` left out the parentheses of `a & (b == c)`,
  without which situ refuses it (26.2105).
- New example: OpenPGP's packets, keys and signatures, read as gpg reads them
  (26.2104).
- A member with no `[since]` behind one of `[since = 1]` is refused, as behind a
  later one: a version may be 0. `example/opentype` had it, and refused an
  empty GSUB or GPOS of version 1.0 (26.2103).
- Mended: Rust did not compile where a `switch` on arithmetic with a truth in
  it, `!m * (t >> 2)`, has an arm of several of an enum's members (26.2102).
- Mended: the Python walker, and so `situc explain`, called a message valid
  that holds a run of structs whose size the image does not carry (26.2101).
- A named value reads a `bit`, as a size does; it took only a `bool`
  (26.2100).
- **Mended: a rule in C++** that reads a member of an arm's struct behind a
  length, or of an element behind what its argument chose, did not compile, or
  asked the struct that holds it (26.2099).
- Mended: Wireshark read what follows a struct of an older version a few bytes
  late where a member of no bytes stands before its `[since]` ones
  (26.2098).
- **Mended: `size(s)` of a struct that ends in a `tlv` region** took the region
  for no bytes in C, and stopped C++'s, Rust's and Python's generators; it
  has the rest of the frame (26.2097).
- **Mended: C ran out of stack for every message** where a length is read in a
  variant's arm or a struct of a run, behind a member of varying size, and
  another length follows: `u8 c[v.o.y]; u8 q; u8 d[q];` (26.2096).
- Mended: C of `struct none [fills_frame] { }` did not compile under
  `-Wextra -Werror` (26.2095).
- New example: PostgreSQL's protocol, read as libpq reads it (26.2094).
- Mended: `size(s.region)` of a covered region of no fixed size stopped
  Python's, C++'s and Rust's generators, and in C compared 0; and Python's
  `10 - size(s)` added what it should have taken away (26.2093).
- Mended: PicoLisp handed out a run of bytes in an arm cut short, where the
  arm is longer than the size its variant states (26.2092).
- A variant may switch on a comparison of a signed field with a number:
  `switch (length < 0)` (26.2091).
- A vector may say that its bytes are no message, and why: `refused`, or
  `refused constraint`, on an indented line under it. `gen-tests` asks it in
  every language and `situc verify` too (26.2090).

## Since 1.25

- `situc` warns of an `opaque` arm that leaves what stands behind its struct no
  bytes, and the editor shows the warnings on `at` and offset tables
  (26.2089).
- Mended: a `switch` on `a || b && c` gave C and C++ that did not compile
  under `-Wall -Werror` (26.2088).
- `gen-checks` of a large schema takes 40% less time.
- Mended: Rust's `validate` of an arm taken by several values, behind a length,
  did not compile under `-D warnings` (26.2087).
- `opaque m[0];` is refused, as `u8 m[0];` is (26.2086).
- Mended: `switch (k & 3)` with `case 1 .. 2, 9` gave C that did not compile
  under `-Wall -Werror`: 9 is not compared with (26.2085).
- Mended: PicoLisp refused a run of a closed enum over `i8` that holds one of
  its members below zero (26.2084).
- Mended: a rule of ninety or more terms joined by `&&` or `||` ended `situc`
  with a traceback, and one of 256 was more than clang reads. Chains are
  written flat in every language, which mypy also checks at once where it took
  minutes (26.2083).
- Mended: `situc gen-tests` compares an `opaque` member as its bytes in every
  language, where in C it did not compile; and a number past 2^63 - 1, or the
  least `i64`, draws no warning in the C and C++ suites (26.2082).
- Mended: the C fuzz harness of a schema with a delimited run of structs in a
  variant's arm did not compile (26.2081).
- Mended: a vector suite in C++ or Rust that states a `[since]` member inside
  an element of a run did not compile (26.2080).
- Mended: a dissector with a struct named `table`, `string`, `math` or as
  another global it calls stopped with an error (26.2079).
- Mended: the dissector read a member placed `at` an argument from the wrong
  place, and took a struct with bits or a placed member before its `[since]`
  fields to be as long as its newest version, and an argument `n && m` to be
  1 always (26.2078).
- Mended: in C as in C++, a named value's `&&` is written `&&`, for clang
  (26.2077).
- Mended: the builder of a struct with a `covers(after)` checksum stored the sum
  of nothing, and did not compile in Rust. There is none now (26.2076).
- Mended: `mypy` refused generated Python where a member placed by `at` has the
  name of its type (26.2075).
- Mended: the Wireshark dissector showed a run of records as raw bytes where a
  record's size reads `remaining`, as SCTP's chunks do, and judged a checksum
  over such a run that was cut (26.2074).
- Mended: `while (kind != kind.two)` was refused of a record whose field is
  named as its enum (26.2072).
- Mended: in C, C++ and Rust, a run's `_next` handed out records past the
  `max` of `until ";" max 6` (26.2073).
- New: `example/smbios`, the firmware's tables as dmidecode reads them
  (26.2071).
- Mended: both walkers read a field through a member that has the name of its
  own type, `legacy legacy;`, from the wrong place. Images packed from such a
  schema change (26.2070).
- Mended: an `at` that names a region, or reads inside one the message holds
  transformed, ended situc in a traceback. Both are refused, the first with the
  name that works (26.2069).
- Mended: the walker's listing has the records of a run in an arm
  (26.2068).
- New: `kernel = fletcher(width, modulus, init)`, a sum of the bytes and a sum
  of that sum: Adler-32, Fletcher-16, u-blox's. `std/kernels.situ` has
  `adler_32` and `fletcher_16`. A packed image with one needs a walker of this
  release; an older one says it cannot compute it (26.2067).
- New: `example/ubx`, a u-blox receiver's messages as tshark reads them, and
  `example/dex` checks its Adler-32: `version` is `lead.version` there
  (26.2067).
- Mended: Python's check of a `covers(after)` in a struct of one size whose
  tables are placed by `at` raised AttributeError (26.2067).
- New: `[endian = big]` on a member whose type is an enum of more than one byte
  (26.2066).
- C++: `a && b` in a named value is written `&&`, not `&`, which clang warned of
  under `-Wall` (26.2065).
- New: the records of a run that is a variant's arm, by count, by number and by
  a cursor, in C, C++ and Rust; a vector may state their fields (26.2064).
- Mended: Python took a terminator for a record, and more of them than the count
  said, in a run that is an arm of a variant that states its size (26.2064).
- **Python handed an argument the number behind `a && b`** where the other
  three handed 1 or 0, if what it asks is 32 bits wide or more and the
  parameter narrower: a `u32 n` of 5 in `s(k = n && n)` was 5 (26.2063).
- New: `example/sctp`, SCTP as tshark reads it (26.2062).
- New: `[endian = little]` on a `checksum` or `tag` a codec computes, for a sum
  stored in another order than the numbers around it (26.2061).
- Mended: a checksum of three bytes compiles in C, C++ and Rust (26.2061).
- Refused, by name: a dotted name in an `at` that leads to no member, `at
  k.nosuch` of a number `k` or `at h.off` past a variant's arm. The first was
  read as `k` and the second crashed `situc` (26.2058).
- Mended: `a && b` of bare numbers, used as a number: Python read `b`, not 1,
  in a `switch`, a size, an `at`, a `let` and an argument, and placed what
  follows by it. Rust's switch on one did not compile (26.2059).
- Mended: builders, edit and owned forms of schemas drawn at random compile in
  all four languages: a table or `switch (remaining)` choosing an arm, two
  arms that select no member, an empty struct's builder, and others (26.2057).
- Refused, by name: `--layer edit` of a struct with a `[since]` member, and
  `--owned` of one that is not a whole number of bytes; neither compiled
  (26.2057).
- Mended: a builder refuses a run of varints, or of words by an argument, of
  another length than the message says; it wrote them all, and its reader
  took what was left over for the next member (26.2056).
- Mended: a C builder of two `while` runs, or of a counted run and a fixed
  one of the same struct, holds each to its own count (26.2056).
- Mended: a `let` named `property`, `classmethod`, `bytes` or as another
  builtin no longer gives a Python module that fails to import or to type
  check (26.2055).
- Mended: a struct named `short`, `cls` or as another local of the generated
  Python no longer makes `required` or an accessor raise. `cls` is spelled
  `cls_` there (26.2054).
- Mended: `required` keeps a run's `max`. It went on asking for more bytes
  where a run `until D max N` had its N already, so a receiver waited for
  ever; and for `before D` it asked for one byte more than the message has
  (26.2053).
- Mended: both walkers said a `when` held that reads an arm in a variant whose
  stated size is too small for it, or runs past the message. (26.2052)
- Mended: a dissector of a struct named as one of its own variables, `arm`,
  `size` or `row`, stopped with a Lua error. (26.2051)
- Refused, by name: `size` in a `when` of a member an arm holds, of a varying
  member of a nested struct, and of a `tlv` region. Each ended in a traceback.
  (26.2050)
- Mended: a size that divides by a field lost its parentheses in the generated
  code: two comparisons beside the division were chained in Python, and C and
  C++ warned under `-Wall`. Regenerate. (26.2049)
- Mended: a run of records ended by a terminator, `row r[] until ";" max 6`,
  went on past its `max`, and so past the size the map and `SITU_X_SIZE_MAX`
  state. Regenerate. (26.2048)
- New example: `mpa`, the frames of an `.mp3` or `.mp2`, held to ffprobe.
  (26.2042)
- Mended: a `when` that reads a member of a variant's arm read that of a nested
  struct instead, where that has a variant and an arm of the same names.
  Regenerate. (26.2047)
- Mended: `unique(k in s.m: k.address)` over `u8 address[6]` did not compile in
  C. (26.2047)
- Refused, by name: a `when` that compares a tag of several bytes, or a run in
  an element, with a number; `s.m[].b`; and `unique` by a number in digits.
  Each failed to compile or never fired. (26.2047)
- Mended: Rust and Python took `size(e.t)`, in a `when` over a run's elements,
  by the enclosing struct's bytes and not the element's. Regenerate.
  (26.2046)
- Mended: C read a field of a nested struct, in an element of a run, from
  where the enclosing struct's bytes would put it: a run `while (more.v != 0)`
  ended at the wrong element, and a `when` over the elements judged wrong,
  where a length comes before the nested struct. Regenerate. (26.2045)
- Mended: where a struct with a tag nests another whose tag has the same name,
  writing what the inner one covers marked the outer stale and not the inner,
  so a message could be sealed with the inner tag unsigned. The map and the
  wire signature change for such a schema: regenerate. (26.2044)
- Mended: C and C++ counted an element that the frame cuts off inside its
  struct's fixed part as one of a run walked to the end of the frame, and
  handed out a view of it, where the struct takes an argument. Regenerate.
  (26.2043)
- Mended: `s0 m[n + 1]` of a struct with no members took a byte for each.
  (26.2043)
- Mended: Rust for a variant with `case 1, 3:` chosen by a number behind a
  struct that takes an argument did not compile, and `situc pack` refused the
  schema. (26.2043)
- Mended: Rust for a size such as `12 / (n + 1)` or `9 % (n + 1)`, a literal
  divided by a field, did not compile. (26.2041)
- Mended: a struct ending in `switch (remaining)` accepted, as the member of
  another, a tail that no arm takes and that it refuses when read alone. And
  a `case` there may be `error` or `opaque`. Regenerate. (26.2040)
- Mended: over a variant with `case 2: opaque;` ahead of a sized arm, C's
  `validate` accepted that arm past the frame's end, and Python's raised
  `UnboundLocalError`. Regenerate. (26.2040)
- A `let` reads an enum's member and names its arms, `(mode == kind.mono) * 3`,
  and may divide by `max(n, 1)` where a size reads it. (26.2039)
- New: `const dlc = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64 };`
  is a table, and `dlc[code]` a number of it wherever one is computed, 0 where
  it has none at that index. C and Rust call a new function of the runtime,
  so take the runtime with the compiler. (26.2038)
- A builder refuses an arm of another length than the argument that sizes its
  variant says; it wrote a message its own reader ends elsewhere. (26.2037)
- C and C++: a member placed by a field two structs down, `at h.i.n`, is read
  where the frame holds `n` though not all of `i`, as Python and Rust read it.
  (26.2036)
- A packed image says a length read through a nested struct that is handed an
  argument, where the field stands at a fixed place in it; a walker answered
  "cannot say". (26.2035)
- C: a struct placed by `at` that holds a number in as many digits as a field
  says gives a header that compiles. (26.2034)
- `situc build --layer edit` writes an arm that is a float, and a run of 16,
  32 or 64-bit words that a field or arithmetic sizes: STUN's unknown
  attributes, BGP's AS paths, FAT16's table. (26.2033)
- `situc wire` says `opaque` for an arm that is passed unread; it said
  `error`. A committed signature with such an arm is one line behind, and
  `wire --check` reports it as compatible (26.2032).
- `example/pci` is PCI configuration space, held to what `lspci` decodes.
  (26.2060)
- `example/msgpack` is a MessagePack value, held to the msgpack library both
  ways. (26.2031)
- Rust: a struct's argument that shifts a literal, `held(size = 1 << k)`,
  compiles (26.2030). It was refused by `rustc`.
- `required` in C, C++ and Rust names the whole need where a length or a
  discriminant masks with a number in hex, `n & 0x7f`; it said one byte more
  than had arrived (26.2030).
- A vector states a member however deep a recursive struct holds it
  (26.2030).
- A `case` may have several values and ranges, `case 1, 4 .. 7:`, and is one
  arm for all of them, in every language and both walkers (26.2029).
- `example/gitdelta` is a git pack's delta, held to git both ways. (26.2028)
- **A rule over a run, and a run's own end, read a value the element names
  with `let`**: `any(i in s.r: i.total > s.lim)`, `until sum(total) == n`,
  `while (total > 0)`; and a rule there reads a varint of the struct the run is
  in. (26.2027)
- **The C walker reads a 64-bit `let` of 2^63 and more as that**: in a rule
  it was a negative number, so `when s.t > 5` held for no such message. The
  generated code was right. (26.2027)
- `example/tga` is Truevision TGA, held to Pillow. (26.2026)
- **A message whose length field measures a fixed array is built**: the C
  builder of such an arm, `u8 key[20]` or `u16 words[3]`, did not compile, one
  of two structs or of digits refused every message, and the other languages
  had none. Nothing read or written by a working builder changes. (26.2025)
- **A `let`, an enum's member or a relation may name a constant of its own
  namespace**, as they may outside one; they were refused. (26.2024)
- **A size that multiplies does not wrap, and `validate` refuses it.** `u64
  samples[width * height]` at 2^31 by 2^31 came to nothing in C, C++, Rust and
  the dissector: the message was accepted, and what follows the run was read
  from where it starts. So did three factors, and a wide element. Take this
  one where a size multiplies what a message says. (26.2023)
- `example/squashfs` is squashfs 4.0, held to squashfs-tools. (26.2022)
- **An argument above 2^31 - 1 arrives as it is.** In C, C++, Rust and Python a
  struct handed anything but one plain member -- an element of a run, a member
  of a nested struct, arithmetic -- got 2147483647 for any larger number, and
  read on with it. PicoLisp reads a struct handed `a ^ b`. (26.2020)
- **A size that divides or compares a `u64` reads the number.** `u8 d[(size + k
  - 1) / k]` over a `u64 size` of 3 GiB was worked out of 2^31 - 1 in all five
  languages, and messages were judged by it. The C, C++ and Rust
  runtimes gain `situ_upto_u64` and its like: take the runtime with the
  compiler. (26.2020)
- `example/stun` is STUN with ICE's and TURN's attributes, held to RFC 5769's
  messages and to tshark. (26.2021)
- **`/`, `%` or `>>` of what may be negative is refused** in a `when` that also
  asks `offset`, `size`, a count or a sum: Python answered differently from the
  others. (26.2018)
- **Rules that did not compile, or raised**, over a run a delimiter ends, a
  varint or digits read by position, and a number behind a counted run in a
  nested struct. **C++ judged `any(i in s.r: i.one.b == 1)` over the wrong
  bytes** where `one` stood behind a run of the element. (26.2012)
- **A rule or a size that reads another struct's `parameter`**, `s.one.k`, is
  refused: it did not compile in C, and in Rust and Python read the struct's own
  `k` where there was one. (26.2011)
- **The walkers count a run the message is too short for** as the languages do,
  in a `when` that asks `count`: it was the length the schema states.
  (26.2010)
- **Security:** C and C++ accessors that read past a message cut short, asked
  before `validate`: the length of a `[nul_terminated]` field and the digits of
  a number behind a run (26.2013), the `extent()` of a struct whose length is a
  number in a nested one (26.2015), `nesting()` of a fixed-size recursive one
  (26.2017) and, in C++, `check()` of a struct that is no whole number of bytes
  (26.2017). C read through a null pointer for the value of a number in digits
  of a later version (26.2014), and in `situ_X_messages` for a rule comparing
  two runs the message is too short for (26.2016).
- A rule reads a member of the struct a run of bytes `[holds]`, `any(r in
  s.each: r.held.offset > s.last)`, and a varint there or in an arm (26.2009).
- **Security:** a run of bytes that `[holds = T]` no longer opens as a `T`
  where it has fewer bytes than a `T` takes (`..._h_view` in C and C++ and
  `h_view` in Python answer BOUNDS, as Rust's did). A getter on such a view
  read past the message unless it had been validated first (26.2008).
- `example/kafka` is the record batches of Kafka's log. (26.2007)
- **The dissector places what follows a remainder or a mask of a sum over a
  `u64`** where the readers do, and stops a `sum(run)` at the most 32 bits hold.
  (26.2006)
- **Rust builds a run whose elements place a member `at` a byte ahead of them**,
  or counted from a struct that holds the run; it refused both. (26.2005)
- **A Python module type checks where a struct is named `annotations` or `bytes`**,
  or a member `bytes` is a number or a run. (26.2004)
- **A generated check no longer fails right code** where a tag covers a run
  whose length zeros make shorter than the schema allows. (26.2003)
- **PicoLisp reads a number in a nested struct as zero where the message is
  short of that struct**, as the others do. (26.2002)
- **An arm of a variant a tag covers takes an argument**, `case 0: many(count = n)
  plain;` inside an `authenticated` region. It was refused. (26.2001)
- `example/dex` is the .dex file of an Android program, from its header to the
  lines of a method. (26.2000)
- **A member behind several lengths is found by one walk**, in C, C++, Rust and
  Python, and its `_offset` names only what stands after the last length before
  it. A struct of many length-prefixed strings is smaller and faster to read:
  fuzznet's `music_row` in a third of the instructions. In Python, an
  `_offset` past the end of a cut-short message is the end, as in the other
  three; it could be a few bytes more. (26.1977)
- **A number behind several lengths is read by one walk** in C++, Rust and
  Python, and **C's owned `_edit_decode` finds each run once**, where it found
  it again for each byte it copied: a message of 32 strings of 200 bytes takes
  a 38th of the instructions. (26.1978)
- **A run may end where a sum does**: `entry pool[] until sum(1 + wide) == n;` is
  as many elements as add up to `n`, for a length that counts something else
  than elements -- a class file's constants in slots, an image's packets in
  pixels -- and `>= n` lets the last go past. `example/classfile` is Java's
  class file. An image with such a run needs a walker of this release.
  (26.1979)
- **C++ compiles a rule over a run whose element's number is digits or a
  varint**, `when count(e in s.x: e.n > 3) > 1`. (26.1979)
- **A comparison as a size is 1 or 0 in every language**: in Rust `u8 d[!(a ==
  2)]` was never there, and `switch (!n)` took the wrong arm; the dissector
  raised on `u8 more[flags > 1]`, or did not load where the size had `&&`, `||`
  or `!`; PicoLisp declined such a struct and reads it. (26.1981)
- **A named value takes `&&`, `||`, `!`, `min` and `max`**, `let u8 has =
  version > 2 && flags;`, and `x & 7` may size a run whatever `x` is, `u8 pad[~n
  & 3]`. (26.1982)
- **A number may take as many bytes as a field says**: `number u32
  offset[offset_size];` is CFF's offset, `number i64 serial[length]
  [minimal];` DER's INTEGER, and either sizes, places and chooses what follows
  as any other number does. An image with one needs a walker of this release.
  (26.1983)
- **The dissector counts by a number whose digits a field counts**, `decimal
  u32 v[n]; u8 body[v];`, where it read 0. (26.1983)
- **A run of one-size elements that ends at a sum has `_next`**, which counts it
  once where the index counts it on every call. `example/cff` is the Compact
  Font Format. (26.1984)
- **Builders in C++, Rust and Python take a number whose digits an expression
  counts**, `decimal u32 v[n - 1]`; in Rust and C++ it did not compile, and in
  Python the build raised. (26.1984)
- **A rule walks a run that ends at a delimiter**: `count(s.blocks)`,
  `any(...)` and the rest over `block blocks[] before "\x00"`. (26.1992)
- **A checksum over a run of structs with `minimal` numbers compiles** in C++
  and Rust, and is checked in Python. (26.1991)
- **A run whose elements an argument sizes is not walked one by one**: CFF's
  offsets, OpenType's kerning pairs, PNG's lines. Element `i`, and what is
  behind the run, cost the same however long it is, and the capability map
  calls it `Random`. (26.1990)
- **C holds each number of a `minimal` run the schema counts to its one
  spelling**, `vli n[2]`, in `validate` and in what a tag covers, as the other
  languages did. (26.1999)
- **The walkers refuse a checksum over a varint that is cut short or spelled too
  long**, as the languages do. (26.1999)
- `example/xz` is the .xz file, down to the chunks of its LZMA2 data. (26.1994)
- **A length is worked out from whole numbers**: `u8 pad[(n + 1) & 7]`, `(a + b)
  / 4`, `n % 5 + 1` and `n > 3000000000` held `n` to 2^31 - 1 first, so a message
  with a greater one was read at other offsets than the walkers', and one cut
  short could validate. C, C++, Rust, Python and PicoLisp; of a `u64`, where the
  length is a mask or a remainder by a power of two. (26.1996)
- **A run of varints as many as arithmetic says**, `uleb catch_all[size <= 0]`, is
  read and checked in PicoLisp, and three runs of structs that hold one build in C. (26.1998)
- **A vector states one number of a run of varints**: `catch_all[0] = 12`. (26.1998)
- **A signed varint sizes, places and is bounded as its sign says**: in C, C++
  and Rust one below zero was a very great length, in C neither `[max = -1]`
  nor `[min = 0]` of one refused anything, and C++ with either did not compile.
  (26.1997)
- **`max(n, -n)` may size a run**, how far `n` is from zero, and so may `max(n,
  7 - n)`. (26.1997)
- **A named value reads a varint of its own struct**, `let u32 tries = abs_size
  + 1;`, as it read a nested struct's. (26.1995)
- **A vector states what an element of a run holds**: `blocks[0].head.size =
  4`, `offsets[2] = 0x40`. `situc verify` and every language's suite compare it.
  (26.1993)
- **A vector states a named value** as it does a member: `kind = 6`, `one.both
  = 0x506`. `situc verify` and every language's suite compare it, and
  PicoLisp's compares a field behind a variant's arm. (26.1988)
- **A builder of one arm refuses values that choose another**, where an
  expression, a number in a member handed over whole, or the frame's length
  chooses it: `switch (first & 3)`, `switch (hdr.kind)`, `switch (remaining)`.
  It built a message that read as the other arm. C, C++, Rust and Python.
  (26.1987)
- **An arm named `t` compiles in a C builder** that takes it as a value; its
  maker is `situ_s_v_arm_t_`. (26.1989)
- **PicoLisp has a getter to each named value**, as the other four do. (26.1986)
- **A variant needs no `default` where its cases are every value there is**: 0
  and 1 of a `u1`, or of `k & 1`. (26.1985)

## Since 1.24

- **A named value reads what a size reads**: `let u64 length = short.len +
  long.len;` of a variant's arms, `let u32 at = table[k].off;` of a run and
  `let u16 body = hdr.len - 4;` of a nested struct, 0 where there is none. An
  image with such a value needs a walker of 1.24 or later. (26.1948)
- **A struct with a member of a later version behind a run to the frame's end**,
  `struct s [version = v] { u8 v; attrs a; u16 late [since = 2]; }`, was refused
  by C whatever its version, where it is an element or a member; C++, Rust and
  Python took one of version 2, for whose `late` there is no room. (26.1950)

- **A builder for a variant whose size is arithmetic over one field**: `variant
  body[length * 8 - 2] switch (type)`, an ICMPv6 option, and JPEG's and BGP's
  `length - n`. The builder is handed the arm and writes the length; a length no
  value states is refused. In C, C++, Rust and Python. (26.1952)

- **`import-proto` reads whole files**: `import` is followed (`-I DIR`, as
  protoc's), `map`, `extend`, packed fields and the editions are translated, and
  a proto3 file needs no `--accept-lossy`. A field written over two lines was
  left out and nothing said. **Names move**: a nested type is `outer_inner`, was
  `inner`; a message field's `known` entry has `type = outer_inner`, was `u8`; a
  repeated one `type = T[]`. A file that does not read is refused. (26.1953)

- **A message in a message is validated**: a `known` value whose `type` is a
  struct of varying extent is held to that struct's own checks, on the wire its
  entry names. A protobuf message whose nested one is cut short verified; it is
  refused, as `protoc` refuses it. (26.1956)
- **A message that can hold itself is followed as deep as it says**: `[limit =
  N]` or `[depth = N]` on structs that hold each other as `known` values, which
  was refused as no recursion. Without one, such a value is framed and not looked
  into, as before. `import-proto` writes `[limit = 100]`, where protobuf's own
  readers stop, so an imported schema refuses a deeper message with the depth
  error. (26.1957)
- **A `known` tlv item is written from its value**: `m_fields_put_score(out, cap,
  1.5f, &written)`, `m_fields_put_ids(out, cap, ids, count, &written)`, in the
  type the read hands out, beside the `_write_` that takes its bytes. In C, C++,
  Rust and Python. A `known` name may no longer be `REGION_put_NAME` of another.
  (26.1959)
- **What a codec makes longer is not written in place**: a field inside a
  compressed, stuffed or parity-coded region was mapped `mutate = InPlaceFixed`,
  so `require in_place(body.x)` held where the byte is not there to write. It is
  `RewriteRequired`, or `InPlaceSlack` where the codec is systematic or seekable
  and its extent fixed. Such a `require` may now be refused; a `.situ.map` moves,
  and no generated code. (26.1960)
- **`require no_alloc(X)` looks into the structs `X` holds**, and passed over a
  region in one that needs storage; a path that names nothing is an error. Such
  a `require` may now fail. **`deterministic(X)` is decided**: every codec at or
  under `X` encodes one input one way. (26.1971)
- **`require absolute_static(S)`, `frame_static(S)`, `static(S)`, `uncovered(S)`
  and `no_tag_invalidation(S)` of a whole struct** ask its members. They held
  of every struct, or of one no single tag covered whole. `aligned(S, n)`, which
  held for any `n`, is an error: ask a member. (26.1971)
- **A run's capabilities are its elements'**, however it ends, and a
  variant's are its arms': `u8 d[n]` is
  not one atomic word, and a run of structs with a big-endian number inside
  is not `MemoryIdentical`. `require atomic`, `memory_identical` or
  `canonical` of either may now fail, and most `.situ.map` files move on
  their lines; no layout and no code. `explain`, the editor's hover and a
  failed `require` name the member a weakness came from, with its reason.
  (26.1976)
- **A run of varying structs that ends at a delimiter**, `form items[] until
  ")"`, is `access = Sequential`, was `Random`: a `require random_access` of one
  may now fail, a `.situ.map` moves, and no generated code. (26.1975)
- **A `when` that no message, or every message, answers is refused**: `s.version
  == 0x300` of a `u8`, `s.len < 0` of an unsigned number. (26.1974)
- **Two cases of a variant for one value are refused**, the second was never
  read, and so is `case 300` over a `u8` beside others. (26.1973)
- **`require max_size(S, n)` of a whole struct is its most**, where it compared
  the least: it held of any struct that can be longer than `n`. `n` is any
  constant expression. **A hand-written buffer sized by such a `require` may be
  too small.** (26.1972)
- **A `while` names an enum's member**, `chunk cs[] while (kind !=
  chunk_type.iend)`, of an enum over bytes too: a PNG's chunks end at `IEND`.
  A `switch` and a `when` read such a label in a nested struct, `switch
  (h.kind)`; an image with one needs a walker of 1.25. A label past 2^63 in a rule or a condition
  compiles in Rust. (26.1970)
- **`import-ksy` reads a switch over strings**: PNG's chunks, OpenSSH's
  public keys, MCAP, Blender and a TrueType font's tables. (26.1969)
- **`import-ksy` compares bytes with a list or a string**, `magic == [0x54,
  0x52]`, `kind == 'MM'`: UEFI signature lists and old cpio. (26.1968)
- **`import-ksy` reads a trailer**, `pos: _io.size - 128`, as the last member
  of its struct: ID3v1, TGA, Fallout 2's DAT and TSM. (26.1967)
- **A `switch` computes with a comparison**, `switch ((a > 1) * 2 + (b > 1))`,
  and so takes a `let` that does, as a size has. (26.1966)
- **`import-ksy` writes a `value` instance as a `let`** where it reads a nested
  number, an arm or an element, not as a struct of no bytes: MessagePack comes
  through whole. Its accessor is `more`, was `more_view.value`. (26.1966)
- **`import-ksy` places what counts from a struct further up**, as `at E from
  s`: a Mach-O file in a fat binary, a code signature's blobs. A member whose
  start may be one of several is left out, and said to be. (26.1965)
- **`at E from s` is taken where `s` nests**: a struct that comes to the member
  only through another `s` may be held outside one, which was refused. (26.1965)
- **`import-ksy` reads a LEB128 number written out byte by byte**, `b1` to
  `b10` each on a condition, as one `varint_type`: most of what was cut short
  in Mach-O. (26.1964)
- **`import-ksy` writes a struct whose stated size is its own as that struct**,
  where it was an arm of a variant no condition could read: iNES and Andes
  firmware come through whole. Its accessors lose a `_frame`. (26.1963)
- **A C++ class is `x_class` where a member is `x_` already**, as the field
  `int` of a struct `int` is, and `x_` is an alias of it; it did not compile.
  `import-proto` tells apart two messages that differ in case alone,
  `LogicUrl` and `LogicURL`, by a number, `logic_url_2`, where it wrote
  `logic_url_`: in Rust those are one type. (26.1962)
- **Names that did not compile do**: a part of a tag called `class`, `value` or
  `len`; a member, type or enum member called `unix`, `linux`, `errno`, `NULL`
  or another macro, which takes a `_`; a struct `std` in C++. A part called
  `tag`, `next`, `at`, `value_at` or `value_len` is refused by name. (26.1962)
- **PicoLisp reads and writes a tlv region**: `(situ_m_fields Msg)` lists its
  items, `(situ_m_fields:user_id Msg)` the values of a `known` one,
  `(situ_m_fields:put_user_id 150)` writes one, and a builder takes them
  appended. A region with an extended tag or an `end`, CoAP's options, is walked,
  and what stands behind it read. A struct of varying size with a constraint has
  a builder, which validates what it built. (26.1961)
- **The dissector shows what a `known` item holds**: `fields: 08e907 (user_id):
  1001`, an enum by name, a run by its first eight, each struct of a run of them.
  CoAP's options are named by their number; they had no names. (26.1958)

- **C and C++ no longer take a tlv tag's part past 32 bits for its low 32**:
  protobuf's field 4294967297 was field 1, found by name; it is 4294967295 now,
  as in Rust and Python, which matched the whole number and hold that now.
  (26.1955)

- **A `known` tlv value is read as its `type`**: `m_fields_value_score(&item, &f)`
  is a `float`, an enum its enum, a struct a view; `m_fields_next_ids(&item,
  &cursor, &n)` hands out a run, packed or not. In C, C++, Rust and Python; the
  accessors that find an item are as they were. `form` may be said of an enum.
  In C a tag named as one of its region's functions -- `next`, `count`, `find`
  -- takes a `_`: `m_fields_next_`; it did not compile. (26.1954)

## Since 1.23

- **Children behind each other in a sized arm are no nesting**: with `struct
  node { u8 t; u8 n; variant b[n] switch (t) { case 1: kids k; default: opaque;
  } }` and `struct kids { node e[remaining]; }`, any tag, length and value,
  `validate` refused a node of many children as nested too deep, and took a time
  that grew with the square of the message or worse. In C, C++, Rust and Python.
  (26.1945)
- **A run of varints counted by a field between two runs of records**, `rec
  a[2]; u8 n; uvar m[n]; rec e; u8 c[e.n];`, ran out of stack for every message,
  in C, C++, Rust and Python. (26.1946)
- **A size, a count, a placement or an argument reads an element or an arm of a
  struct the message holds**: `u8 b[header.table[k].len]`,
  `u8 d[header.opt.len]`, one struct down or several. An image with such a read
  has a new opcode, which walkers before 1.24 refuse by name. (26.1939)
- **Python: a run handed an argument that stands behind something of varying
  size**, `vs a; u8 n; lace(k = n) d[2]; vs c; u8 e[c.n];`, ended in
  `RecursionError` for every message where a second such size followed.
  (26.1940)
- **An arm whose length the message counts, `case 0: u8 c[n];`, answers BOUNDS
  where that is more than its variant's stated size**: the accessors in C, C++,
  Rust and Python handed out what follows the variant. `validate` refused the
  message already. (26.1929)
- **A size divided or masked by a named constant** read a member past 2^31 as
  2^31 - 1: `w % FIVE` and `w % 5` differed, in C, C++, Rust and Python.
  (26.1918)
- **`indexed(.., base = message)` around a struct builds, and reaches the
  message**: C, C++ and Rust did not compile, and Python refused an element
  outside the struct the table stands in. A table with nothing behind it in a
  struct another one holds is warned about. (26.1917)
- **`case X: error;` refuses X**, as VERSION, whatever the variant's `default`
  holds; `validate` took such a message in C, C++, Rust and Python. PicoLisp
  refused it. A variant whose every arm is `error` is refused by the compiler.
  (26.1911)
- **PicoLisp: a size that masks, shifts right or divides a field of 32 bits or
  more reads all of it**: `u8 a[(w >> 31) * 3]` was always empty. (26.1913)
- An image of a variant with a `case` past 2^63 has that case; both walkers read
  what follows the variant in the wrong place. (26.1912)
- `index` in an argument of a run is the element's own, from 0:
  `segment(n = lacing[index]) segments[count];` hands each element its own
  length. A name `index` the schema declares means what it did. In a counted
  run of them an element of no bytes may stand before one that has some, as in
  an Ogg page, up to 65536 and eight for each byte of the frame. In C,
  `situ_S_M_arg_P()` takes the index where the argument reads it, and nowhere
  else. An image that has one needs a walker of this build. (26.1897)
- The dissector asks a rule over a run whose elements are handed an argument by
  that argument; it measured them by the preferences, and flagged messages the
  readers take. (26.1897)
- `situc import-ksy` carries `_index` over in what a repeated member's type is
  handed and in its `size`: Ogg's pages are read whole. (26.1897)
- A size, a count, a placement or an argument reads a member of an earlier
  variant's arm: `u8 body[opt.len]` behind `variant opt switch (flags & 1) {
  case 1: u16 len; ... }`. It is 0 where that arm is not the one chosen. An
  image that has one needs a walker of this build; nothing else moves.
  `import-ksy` reads a member under `if:` so, where it left the reader out.
  (26.1896)
- **`validate` refuses a counted run of records its variant has no room for**:
  `case 1: rec two[2]` in a variant that states the bytes of one `rec` was
  taken, in every language but PicoLisp. (26.1916)
- A size, a count, a placement or an argument reads one element of a run by its
  index: `u8 a[lens[k]]`, `u8 b[n] at table[k].offset`. It is 0 where there is
  no element `k`. An image that has one needs a walker of this build; no other
  image, and no other schema's code, moves. `import-ksy` carries one over.
  (26.1895)
- **A member behind a variant with a run of records in an arm has its
  accessors**, `u8 tail[m]` behind `case 1: r x[n]`: no language placed one.
  `validate` took a message whose `tail` runs past its end. (26.1877)
- C and C++: a `when` that asks a number as a truth, `!(a * b)` or
  `max(a, 3) && b`, compiles under `-Wall -Werror`. (26.1907)
- A nested struct that ends in `pad_to(n)` and whose last pad bytes were
  dropped is there, and its extent ends with the frame, also where a member's
  place depends on the lengths before it: `validate` refused it as BOUNDS and
  its view with it. (26.1902)
- Rust and Python: a struct that holds itself, cut short inside a message, is
  BOUNDS, as in C and C++. Where its first bytes read as a count, `validate`
  could answer CONSTRAINT, nested too deep, for bytes that hold no struct.
  (26.1901)
- **An arm that ends at a delimiter ends inside the size its variant states.**
  In `variant b[n] switch (v) { default: u8 z[] until ";"; }` the scan went on
  behind the variant, so `z` could hold bytes of the member after it and
  `validate` took a message with no `;` in the variant. It is refused as
  CONSTRAINT now, and `_len`, `_span`, `_terminated` and the bytes stop at the
  variant's end, in every language and in the dissector. In a region with
  `[allow_unverified_read]` whose variant takes its size from a field in the
  same region, such an arm is read through `inside()` alone. (26.1900)
- A variant whose size the schema writes, `variant b[3]`, refuses an arm that
  takes more, and a run of records in it without its delimiter. (26.1900)
- Rust: a length or an argument that divides or shifts a field of a nested
  struct with a `parameter` compiles. (26.1888)
- The C walker compares an argument past 2^63 as what it is; it took any for
  2^63 - 1 and refused messages the readers accept. (26.1931)
- C: `u8 f[remaining] [encoding = ascii]` in an arm of a variant that a
  sealed region sizes generates; it stopped `situc`. (26.1930)
- Python: the last element of a run `until` a terminator ends before it; its
  `bytes` held the terminator. (26.1934)
- What a size reads of an arm may be in a struct of any length, `opt.h.count`
  with a header `h` that ends in a run, or in one handed arguments. (26.1937)
- The walkers take an offset table's element of no bytes at the frame's end.
  (26.1938)
- The walkers list nothing behind a run whose size the image does not carry;
  they took the run for its least and listed other bytes. (26.1943)
- A size, a place or an argument reads a number two or more structs down,
  `a.b.n`, where `b` is handed an argument too; it stopped `situc`. (26.1942)

### The dissector

- A size that shifts, masks or divides a `u64` by a constant is exact:
  `w % 10` was wrong past 2^63, and `w >> 62` took the rest of the frame.
  (26.1935)
- `align_up` around a shift or a mask is measured. (26.1936)
- **An `indexed` region is read**: each element where the offset table says. It
  read them out of the table itself, and placed what follows wrong. (26.1915)
- **A rule that asks a number as a truth is shown only where it holds**: `when
  s.flags & 1 && s.n == 2` was shown wherever `n` was 2, and `any(..) && ..`
  alike. A run `while (more)` over a plain number ends. (26.1909)

### The compiler's own tools

- `build --layer edit` names each arm placed by `at` that a builder of several
  variants leaves out. (26.1933)
- An `identify` with evidence nothing can test, a misspelt field among it, is
  refused by every command and not by `situc identify` alone. (26.1932)
- `import-ksy` carries a size, a condition or a switch over that reads an
  element or a member under `if:` of what a type's member holds,
  `header.table[i].len`: DER comes through whole. (26.1944)
- `import-ksy` reads a member called `length`, `size` or another of Kaitai's
  methods as the member it is: DNS packets come through whole. (26.1910)
- `import-ksy` keeps a member that is placed or sized under a condition, `body:
  {pos: ofs, size: n, if: n != 0}`, where it had cut the struct short. (26.1908)
- `import-ksy` keeps a `valid` that is no plain bound -- a list, an enum's
  labels, an expression, one on a bit field -- as a `when`, where it had
  accepted what Kaitai refuses. (26.1905)
- `import-ksy` reads a text member asked only for its `.to_i` as `decimal`, so
  what it counts is kept. (26.1906)
- `import-ksy` reads `vlq_base128_be` and `vlq_base128_le` as a varint, so what
  they size is kept: MIDI, protobuf and dex come through whole. (26.1904)
- `import-ksy` writes `size: (- _io.pos) % 4` as `pad_to(4)` where the struct
  starts at a multiple of four, instead of cutting it short. (26.1903)
- Generating Python from a struct of thousands of members, as `verify` does,
  or C from many, takes half the time. (26.1887)

## Since 1.22

### The map and the wire signature

- A size, a count or a placement reads a value a member's struct names:
  `u8 x[h.length]` over `let u16 length = ihl * 4`. It was refused as not in
  scope, and in a placement a traceback. (26.1880)
- A variant switches on an expression, `switch (flags & 3)`, on a `let` or on
  a comparison, where it took a field alone. (26.1882)
- **A `[secret]` field that decides a layout through a nested struct, a
  parameter, a run's `while` or `[version = k]` is refused**, as one named
  directly was: a message's length or the bytes read gave it away. A public
  field with the name of a nested secret one is no longer refused. (26.1883)
- Wireshark: `[since = N]` asks the struct's own version. Behind a nested
  struct with a field of that name it read the nested one. (26.1884)
- PicoLisp: what follows a variant of one width is read behind it also where
  the message chooses no arm, as in the other languages. (26.1885)
- C: a varint in a struct placed by `at`, held one struct further down,
  compiles. (26.1886)
- `[since = N]` may stand on a run, a struct, a run of structs, a varint and a
  number in text, where it was refused for all but one scalar. An older
  message has no bytes of it and its accessors answer VERSION; what cannot be
  carried is refused with a reason. (26.1792)
- `reserved u8[n] [since = 2]`, a reserved run the message measures, is
  refused: its length was counted in every version. (26.1792)
- `[version = p]` may name a `parameter`, so that a record takes the version of
  the message it is in: `drive(rev = head.ver) d[n]`. (26.1793)
- `situc wire --check` calls it breaking where the records of a run gained a
  member: every one after the first moves. It said that nothing did. (26.1794)
- A member of a sealed region behind a variant, a `reserved` run or a pad there
  was read too early by all four languages. Behind a variant chosen inside the
  region it has no accessor now; `inside()` reads it. (26.1834)
- Python: opening a sealed region checks its `reserved` bytes. (26.1834)
- A length or a choice named inside a sealed region, by a nested struct's field
  too, compiles in every language. (26.1833)
- An `opaque` run reads as a `u8` run does, in every language: behind a member
  the data sizes (C did not compile), as `opaque o[remaining]` (its length was
  missing outside C), cut to the frame, and in an arm, which had no accessor.
  Both walkers refuse a message cut short in one. (26.1835)
- An arm that ends at a delimiter honours `[quoted]`, `[escape]` and `[trim]`,
  and may end at one of several (`until ";" | ":"`), which C did not compile.
  What follows such a variant was read from the wrong byte. (26.1836)
- A token or an encoding is checked on what `[trim]` leaves: C++, Rust, Python
  and both walkers refused `" get "` where C took it. A signed or `scaled` text
  number in an arm is read as one: `-4` was refused, and Python raised a
  `NameError`. (26.1836)
- A text number in a sealed region is read through `inside()`. C did not compile,
  and the C++ and Rust gates read its digits as a big-endian integer. A variant
  sized by a field of its own region no longer stops the compiler. (26.1840)
- **Rust: a float or a `bcd` field in a variant's arm was read by its bits**, 1.5
  as 1069547520.0 and 0x45 as 69. (26.1843)
- `[min]`, `[max]` and `[must_eq]` on a float compare its value everywhere: Rust
  and both walkers compared its bits, and a bound naming a field cut the
  fraction off. A bound that names a float is refused, and one on an `f16`.
  (26.1843)
- More is checked. C: the terminator of a `[nul_terminated]` field behind a
  variable one, and `reserved u8[2]` in an arm. Every language: `reserved u8[n]`
  and `decimal x[n]` in an arm, whose length the message counts. (26.1843)
- `[version = f]` over a signed field or one with a fraction is refused: C and
  C++ took a version of -1 for the newest, Rust and Python for the oldest.
  Write it unsigned. (26.1841)
- In C, a tag in a struct nested in one that takes a parameter compiles.
  (26.1799)
- In C, a struct holding one with a number in digits counted by a field
  compiles. (26.1798)
- `u8 x[one.d]`, where a field of `one` counts the digits of `d`, compiles in
  C++, Rust and Python, and in C wherever `one` stands. Python no longer raises
  a TypeError where a struct is named `one`. (26.1844)
- C and Python take an element below zero of a run of an `enum : i8`: it was
  refused as unknown. Rust did not compile one. (26.1845)
- `[since]` on a scalar placed by `at` is refused, as on a run: the struct's
  least size came out too small, below zero for some. (26.1847)
- A bit field of 58 bits or more that ends in a ninth byte is refused: all but
  Python lost its top bits, and writing it cleared the field before. (26.1848)
- `[holds = T]` on a run placed by `at` is refused: it did not compile outside
  Python. `T x at o` places the struct. (26.1849)
- An enum may be named by a C++ keyword (its class is `break_`) or as Python's
  own `bytearray` or `as_enum`, and a struct `check_fast`: the C++ or the
  Python was broken. A member `_at`, `_len`, `_msg` or `_read` is `_at_` and so
  on in Python, whose accessors read other bytes. (26.1846)
- A run placed by `at` is held to its `[must_eq]`, `[nul_terminated]`,
  `[encoding]`, `[chars]`, `[matches]`, `[ascending]`, token set and decimal
  digits, and a float there to its bounds, where the message puts it, in all
  four languages and both walkers. C did not compile and the others read other
  bytes, or did not look. One with a stated check that the message does not
  hold is BOUNDS, and so is a length past its `[size = N]`; C's `_view` of
  that one is as long as its count says. The dissector says so of its order
  too, and of an empty one past the end. (26.1842)

### The compiler's own tools

- Compiling a schema of many structs, or reading it for `verify`, takes from
  half to a seventh of the time. (26.1887)
- `situ-walk` lists a nested struct whose variant has no arm for the message, where an argument
  is taken below it, as the generated readers do; it said there was none. (26.1928)
- `situ-walk` and the embedded walker hold a run's count to 32 bits where a sum or a product
  makes it, as the generated readers do, and not to 2^31 - 1. (26.1927)
- Rust: a builder handed a holder's start, for a member placed `at E from holder`, takes it as a
  place in the bytes it writes, as the other languages do. It read it as an address. (26.1926)
- PicoLisp: `validate` takes a counted run whose elements have no bytes. (26.1925)
- C++, Rust, Python: the builder of an arm is told apart from a struct of the same joined name
  by an underscore. It was a second definition, which Python let replace the first. (26.1924)
- C: `gen-checks` writes and reads back a member whose byte order an `endian_marker` says, as
  the other languages' suites did. (26.1922)
- `identify` takes an `endian_marker` as evidence, either of its values, and refuses a number
  whose byte order the file or the machine decides. It read one as big-endian, so a
  little-endian file was called another format. (26.1920)
- C++: `required` declares no unused `pos` in a struct named `post_offsets`. (26.1894)
- `gen-tests` compiles for a vector that states a `[since]` member, in C, C++ and Rust, or
  an enum in an arm, in C and C++; it and `situc verify` take `one.x` where `one` is a
  `[since]` struct. (26.1893)
- C: a fuzz harness under UBSan no longer stops at a negative float. (26.1892)
- Compiling a schema of many structs takes half the time. (26.1891)

### Corpus

- `example/opentype`, `example/tzif` and `example/gettext`: fonts, compiled time zones and
  message catalogues, each held to another reader over the files a machine has. (26.1923)

### The dissector

- What a struct held in another places past its own bytes, `at place from inner`, is read in
  the message; it was called cut short. (26.1921)
- A `[min]`, `[max]` or `[must_eq]` on a float is checked, wherever it stands.
  (26.1843)
- An arm's member and one placed by `at` are held to their values, enum and
  other checks, and an arm in a variant that states its size is shown as its own
  bytes, and MALFORMED where it is longer. (26.1839)
- A run is held to all `validate` holds it to: each element of an enum's or of
  packed decimal, a NUL in its capacity, counted digits, a token's word, a
  pad's bounds; and a member to a bound over a field or past 2^53. (26.1838)

### Reading

- What follows a struct that holds itself through a member placed by `at` was read from
  the wrong byte in C, and did not compile in C++. (26.1890)
- A struct of no one size placed by `at` where the message ends is BOUNDS, where a
  view of no bytes was handed out; C's getters read past the message there. (26.1868)
- `[fills_frame]` and `size(s)` work where an arm of `s` is a run of records, which
  stopped the compiler. (26.1869)
- The setters of a field inside a `coded` region are gone: C, and under a checksum every
  language, stored the value over the compressed bytes. (26.1870)
- C, C++: a run of records that take the rest counts one that a message cuts within its
  fixed bytes, as the others do. (26.1871)
- A length with `%` or `/` by a constant divides the number whole: from 2^31 C, C++ and
  Rust divided 2^31 - 1, and so placed what follows a padding wrongly. So does one with
  `>>` past 2^63, and a table's count from a nested struct in Python. (26.1875)
- A struct's argument may be read through one that takes an argument, behind a run:
  the walkers had no answer, or refused a good message. (26.1874)
- C: a bound over a varint in a struct with a `parameter`, and two structs with a
  `one.m`, a number in one and a run in the other, did not compile. (26.1873)
- A struct that is not whole bytes is refused as a member, as it was as a run: C named
  a size that does not exist. Close it with a `reserved`. (26.1867)
- What follows a run of varints counted by arithmetic, `num a[n & 3]`, was placed as
  though each varint were one byte. The walkers and the dissector had it right. (26.1866)
- `[max = head.t]` compared the struct's own `t` where it has one, in every backend, and
  was refused where it has none. It reads the field it names. (26.1864)
- A length, an `at`, or a `while` may read a field of a nested struct that takes a
  parameter: C, and for `while` C++, did not build. (26.1863)
- An offset table counted by a number had no entries in C and did not build in C++;
  one counted by arithmetic, `count = n + 1`, was read by nobody. (26.1862)
- `[min]`, `[max]` and `[must_eq]` may name a varint, and a `[since]` field where the
  member they are on is as late: both failed to build. A 64-bit varint held to a
  field is refused as a `u64` is, having been compared signed. (26.1860)
- Two members of one struct may not share a name whatever they are: a variant, a
  region, a `tlv`, or two tags left unnamed. (26.1861)
- The packed image sized a member by a held struct's `authenticated` region where
  that had the name of the field meant, and both walkers misread the message.
  (26.1859)
- The C walker refused a good frame that ends at a `parameter` behind a member of
  varying size. (26.1858)
- Rust: a struct of one size a version, with a `parameter`, made code that did not
  compile. (26.1857)
- Rust: `<m>_bits(index)` is an element of an enum's run as its number, named or
  not, as `<m>_bits()` is a single member's. (26.1856)
- A struct with a `[since]` tail that holds another struct with one is as long
  as its version says. It was measured with the tail in every message, and what
  stands after it was read too late. The walkers were right. (26.1855)
- C: in a struct with a `parameter`, a run of a 16-bit or wider enum was checked
  at the wrong elements, so `validate` passed values the enum does not name, and
  the edit layer copied a run's values from the wrong places. (26.1854)
- C has `<s>_<m>_value` for a number placed `at` an argument, as the others do.
  (26.1852)
- PicoLisp reads an `opaque` run, what stands behind one, and judges its struct.
  (26.1851)
- A vector may state the bytes and the number of a member placed by `at`: the
  suites `gen-tests` writes did not compile in C, C++ or Rust, and `situc
  verify` took the number for hex. (26.1850)
- Both walkers judge a struct with a run of `[must_be_one]` bytes, and one with
  an arm bounded by a field, `u8 x [max = n]`: they declined it. (26.1845)
- A run of values that are no whole number of bytes, `u4 digit[n]`, `u1 seen[n * 8]`
  or `i2 step[remaining]`, is read by its bits in every language and both walkers:
  C read the first at every index, and what stood behind one was read from its own
  start. One nobody could read right is refused, with what to write instead.
  (26.1837)
- The walker's listing counts the elements of a fixed run in an arm that the
  frame holds, as the generated code does. (26.1797)
- `required` owes a counted run of fixed-size records as soon as the count is
  here, and no longer only where the run starts. (26.1796)
- A `[since]` tail whose version stands behind a run is counted as the version
  says by `required`, by a nested struct's extent and in Wireshark: the newest
  version's bytes were counted in every message. (26.1795)
- A run of structs as a variant's arm is framed whole: `required` counted its
  first element only. An arm's `[since]` is asked by `validate`; an enum run,
  packed decimal and `[ascending]` in an arm are checked. (26.1790)
- Erasing a `[secret]` arm or `[since]` member touches only what the message
  has: it wrote past a short or older one. (26.1790)
- In C and C++ the setter of a version takes the message, and invalidates
  views, where another struct holds the versioned one. (26.1790)
- Python refuses an element of a fixed run of structs, and a number in text of
  a fixed width, that the frame does not hold. PicoLisp gives NIL for the
  number. (26.1790)
- In Rust a `[padded]` number whose digits the frame does not hold is
  `Err(Error::Bounds)`: it was zero. (26.1790)
- A fixed run of 16-bit enums behind a variable member compiles in C++ and in
  Rust, and Python's `validate` no longer raises AttributeError. (26.1790)

## Since 1.21

### The map and the wire signature

- A variant, a region or an `authenticated` block behind an unbounded member
  is as long as what it holds, not Unbounded: gzip's `header_crc`, behind a
  file name, is `0..2`. `situc wire --check` shows the line that moved, and
  `[equalize]` is no longer refused there. (26.1744)
- A variant, a region, a tag, an `opaque` or a pad behind a delimited member
  is `Scanned` and `Sequential` in the map, as a field there is: it said
  `Dynamic`, and random access. A `require random_access` on one is refused
  now. (26.1745)
- A member behind a run whose elements say their own lengths -- a counted run
  of variable structs, a `while` run, a run of varints -- is `Sequential`,
  since its accessor steps over the run; behind a struct or an arm that holds
  a delimited member it is `Scanned` as well. Both were random access: DNS's
  `qtype`, behind a name. `require random_access` on one is refused now.
  (26.1746)
- More fields' setters invalidate outstanding views in C, C++ and Python, as
  a length's does: one that chooses between arms of no fixed size, that a
  `while` run's condition reads, that states a length inside an arm or a
  sealed region, or that holds a varint's continuation bit. They left views
  valid over bytes that had moved: gzip's `fname`, HTTP/2's `length`,
  pcapng's `total_length`, DTLS's record `length`. In C and C++ such a setter
  takes the message now, so a call to one gains an argument. (26.1747)
- A length, a place, a choice of arm or a `while` condition read from a
  nested struct's `[since]` field is refused: an older message has other
  bytes there, which were read as the length. (26.1748)
- `canonical` is `NonCanonical` for a member behind skipped whitespace, an
  `[equalize]`d variant whose arms differ, a variant sized in bytes with an
  arm that can be shorter, a member placed by `at` past bytes nothing reads,
  and an `indexed` region. Two messages could validate and read the same
  there, so a `require canonical` over one is refused now. (26.1749)
- `reserved` bytes with `[since]` are checked only in a message that has them.
  An older message was refused for what followed it, and in C and C++ one cut
  before them was read past its end. (26.1756)
- A `when` over a `[since]` member is refused: it did not compile in C, C++ or
  Rust and raised in Python. `[max]`, `[min]` and `[must_eq]` on the member
  are asked only where it is there. (26.1757)
- The Python walker no longer holds an older message to a `default` arm that
  arrived later. (26.1758)
- An `invariant` over what fields hold, `s.total == s.a + s.b`, is refused:
  nothing recomputed or checked it. A `when ... refuse` does. (26.1759)
- A variant that chooses by a member placed by `at`, and a delimited run
  placed by `at`, are refused: no language compiled either. (26.1800)
- A struct that hands `remaining` to a member has no `required`. C's called a
  message whole before it was, and Rust and Python did not generate. (26.1801)
- `situc wire` states what an arm holds (its width, bounds, length and
  arguments), an `endian_marker`'s bytes, how deep a recursive struct nests and
  the value of a `const` in a `when`. `wire --check` compares them, and each
  `when`, `follow`, `grammar` and an enum's integer, which it had passed over.
  A contract written before reads as unchanged; write it again to have these
  checked. An unchanged schema whose variant situ now knows a most for (gzip's
  `header_crc`) is no longer BREAKING. (26.1810)
- A `max` on a `[remaining]` run of elements with no longest form is on the
  run's line, `max-count=3`, and `--check` compares it. (26.1824)
- The size a variant states is held to a length's rules: `v[sum(k)]` of what is
  no run did not compile or stopped `situc`, and a `parameter` it reads has to
  be `[stream]`. (26.1811)
- A member placed by `at` inside a region a tag covers is not covered by it:
  the map said so of bytes that may be anywhere, and C did not compile.
  (26.1812)
- A recursion closed by a member placed by `at` compiles. (26.1813)
- Refused, where the code written did not compile: a `when` reading a member
  placed by `at` or a whole struct, and any length, bound or choice reading
  such a member of a nested struct (26.1814); a run of a struct that is not
  whole bytes, and such a struct or a bit field placed by `at`; a varint, a run
  of an enum or a number in digits placed by `at`; `at`, `[min]`, `[max]` or
  `[must_eq]` reading what is not one number. (26.1815)
- Rust: a covered setter whose member is past the frame no longer marks the tag
  stale for a write it did not do. (26.1816)
- **A checksum or tag over a region that ends in a fixed-width field behind
  a variable one covered the wrong bytes**: C left the field out, and C++, Rust
  and Python went on to the end of the frame. (26.1817)
- `u8 f[n]; u8 p[3 - n] at ...;` no longer counts `p` into the struct's size,
  which made C and C++ read `f` as empty. (26.1818)
- C: a recursive run of a stated count, and a sealed region that runs to the
  end of the frame behind something variable, compile. (26.1819, 26.1820)
- A variant behind something variable whose first arm is a struct placed by
  `at` compiles in C. (26.1825)
- C: `required` over a variant that chooses by a number in digits called a
  message whole while a shorter number than its type is wide stood alone:
  `decimal u32 k[1]`, then an arm. (26.1826)
- `u16 v[remaining] at n`, elements wider than a byte to the message's end, was C
  that did not compile, and elsewhere a `validate` that counted from the wrong
  byte. A struct's `validate` says nothing of such a run, as of every located one,
  and a `max` on one is refused: put it in a struct and place that. (26.1829)
- **A varint that nothing reads, standing between two lengths that both stand
  behind something variable, made every reader recurse until its stack was
  spent**, on any message and in all four languages. (26.1828)
- **A nested struct in a sealed region: an opened region no longer has accessors for
  the arms of its variant, which read an arm whichever was chosen, nor for its
  members where the message decides its place**, which C++, Rust and Python read
  from the wrong byte and C did not compile. `inside()` reads both. (26.1830)
- C++: a `[since]` member in a sealed region compiles. (26.1831)
- `situ-walk` and the Python walker find the arm of a variant inside an
  `authenticated` region behind something variable, and give a variant whose arms
  are all of one size that size where none is chosen. (26.1832)
- `at f.a`, of a run `f`, is refused with its reason; it stopped `situc build`.
  (26.1827)

### The compiler's own tools

- `situc advise` offers a move or an equalization only where taking it does
  what it says. Moving a length behind the bytes it counts, a member already
  behind another variable one, and `[equalize]` beside an unbounded arm were
  offered, and over half of either kind was refused by the compiler or
  returned other than was promised. Equalizing is priced from the smallest an
  arm may be, not from its largest: FAT's table said 3 bytes at worst, and is
  4 GB. An unbounded variant is told which arm to bound, and each of several
  unbounded members no longer says that it alone makes the struct
  allocatable. (26.1743)
- A vector names a field of a struct placed by `at`, `name.name = 61 62`:
  `situc verify` said that a memoryview has no such attribute, and the suites
  `gen-tests` writes did not compile in C, C++ and Rust, and raised in Python.
  (26.1789)
- Both walkers measure a sealed region whose run takes what is left: a tag
  ahead of one covered nothing to them. (26.1823)

### The dissector

- `u4 all[remaining] max 3` of three nibbles is not past its `max`. (26.1804)
- A tag behind a region sized by a varint inside it, and an arm `[since]` a
  later version than the message's, are not called cut short. (26.1769)
- Packed decimal with a nibble over nine is MALFORMED, `<member>_digits`.
  (26.1768)
- A run counted by a quotient of `remaining`, and a sealed region sized by a
  field behind a variable member, are placed, with what follows them: a pack
  index's checksums and keystore's tag. (26.1767)
- A part of an element at the end of a `[remaining]` run, a run past its
  `max` (`<run>_past_max`), and a `[since]` member the version has and the
  frame does not are MALFORMED. (26.1766)
- A run that stops at an element whose own number the frame cuts is
  MALFORMED, and a counted run of elements that may be empty is not. A
  nested struct of no bytes at the frame's end is no Lua error. (26.1765)
- A tlv region that stops at an item the frame cuts is `<region>_fits_frame`,
  and at one no rule admits `<region>_arm_selected`, both MALFORMED.
  (26.1764)
- An arm that is a run of structs is walked, each to its own subtree, where
  its bytes were stepped over; one the frame cuts is MALFORMED and one of no
  records is not. An `opaque` arm of a stated size is stepped over. (26.1763)
- A struct ending in a `[remaining]` run has an extent, so a run of them is
  walked: ISO-BMFF's boxes were one raw row. (26.1762)
- A nested struct's dissector is a function in the file's `situ_into` table,
  called as one. Through `Dissector.get`, a message of more than 500 records
  was a Lua error. (26.1761)
- A frame shorter than a struct's least size is MALFORMED, `<struct>_size_min`,
  and claimed: it was shown as `Data`, or not at all where the struct is an
  arm's. An expert of a namespaced struct is named as its fields are, without
  `::`, which Wireshark refuses. (26.1760)

### Reading

- PicoLisp follows a variant's arm placed by `at` to a struct of any size,
  and reads `offset(s)` in a rule: a list whose sections say where the next
  one stands. (26.1755)
- PicoLisp validates cpio's and ustar's entries and USB's token: bytes
  reserved by a length, `[nul_terminated]`, a bound naming a member, a size
  by `popcount` or by a sum of wide numbers, a checksum of a few bits.
  (26.1754)
- PicoLisp validates GPT's and ustar's headers, a struct with an
  `invariant` over sizes, and a rule over a `let`. A rule over `sum(run)` was
  taken to hold of a run of no bytes whatever it asked. (26.1753)
- PicoLisp reads a member and a variant's arm a `[since]` adds, and
  validates a struct with a `[version]`. (26.1752)
- PicoLisp measures a struct that holds itself once in a call: 16 nested
  JSON arrays took 40 seconds to validate, doubling with each level, and
  take under a millisecond. (26.1751)
- PicoLisp validates a struct that holds itself under a `[limit]`, alone
  or below a `[depth]`, a chain linked by `at` among them; counts each
  cycle's levels apart, where a struct of one cycle held by another's
  bytes was refused below its bound; and reads a member behind a nesting
  past the bound where the other readers do. (26.1750)
- A length in a nested struct whose byte order a marker decides, the
  struct's own or one it is handed, is read in that order: no target
  compiled, and Python raised. (26.1785)
- Rust takes a comparison as the number it is where a member is handed one
  (`opt(present = n != 0)`), which did not compile. Python hands an element
  of a fixed-count run of fixed-size structs its arguments. (26.1786)
- C++ declares the classes of a cycle by the names it defines them under,
  where a member shares its struct's name. (26.1787)
- A struct with a run of records in one of its arms can be an element of a
  run and a member of another struct in C, C++, Rust and Python. C declined
  the run or stopped `situc build`, C++ and Rust did not compile, and Python
  raised. With a member of no fixed size behind that arm all four say that
  they cannot measure it, and C compiles with a second variant there. Both
  walkers took such a run to the frame's end for whole where the frame cuts
  it, and the C walker counted its depth one too many; the Wireshark
  dissector shows one whose records take arguments. (26.1788)
- A member handed `remaining` is handed the bytes from its own start, and
  an arm of a variant that states its size those to the variant's end, in
  every reader: C, C++, Rust and Python handed such an arm the rest of the
  message, and the Python walker counted from the struct's start. A struct
  whose last arm or run is handed it has no `required` or framer, which
  in Rust and Python did not generate at all. (26.1770)
- `default` written before a `case` no longer takes that case's values, in
  C, C++, Rust, Python and the dissector. A variant with only a `default`
  gives a dissector Wireshark loads. (26.1771)
- `namespace zz { import ...; }` takes a schema with a field named as its
  type is, `kind kind;`, and a switch, a size or a condition that reads it.
  (26.1774)
- `required` no longer counts a byte for a nested struct that may have
  none, in C, C++, Rust and Python: HTTP/2's padded HEADERS with an empty
  block was told two bytes of its one. (26.1775)
- `T x[remaining] max N` refuses a frame of more than N elements where the
  elements differ in size -- structs that say their own length, varints --
  in every reader and in Wireshark (`<run>_past_max`): they were not
  counted, and any number passed. A `max` over elements nothing can measure
  is refused by the compiler. (26.1802)
- A `max` on a `[remaining]` run in a variant's arm is held to, for elements
  of any kind: no reader asked. (26.1803)
- `unique` takes a run bounded by its `max` alone. (26.1805)
- A `[remaining]` run in a sealed region is held to its `max` and to whole
  elements: the open refuses what breaks either with BOUNDS, and `validate`
  does under `[allow_unverified_read]`. Nothing asked. (26.1822)

### Importing

- `situc import-ksy` carries over a condition or a switch that is an
  expression, `pos` from the stream Kaitai counts it from, `io: _root._io`,
  `_parent._parent.x`, `?:` in a size, a value read through a member,
  `eos-error: false`, a run that ends at an enum's label, and bits in an
  order of their own. A `pos` in a type nested in a sized one was read from
  the start of the message, and is left out by name where situ cannot count
  it. All 195 specs of Kaitai's library import and build in C and Python;
  89 come through with no struct cut short, where 61 did. A member under
  such a condition is a step further down, `x.x_if.x`. (26.1781 to 26.1784)
- `situc import-ksy` reads a run of `contents` whole, where it read the
  first; gives a type of an imported spec that spec's `_root` and bit
  order rather than the importing file's; and reports what it left unsaid:
  text shorter than its `size`, a value instance's `if` and `enum`, a
  terminator in UTF-16. (26.1780)

### Corpus

- `example/bgp`: a BGP-4 session's messages, an UPDATE's routes and path
  attributes in full, under AS numbers of two octets or four. (26.1772)
- `example/zstd`: a `.zst` file's frames down to a compressed block's
  sections and Huffman streams, with frames zstd wrote. (26.1773)

## Since 1.20

### Reading

- The Python walker's listing reads an arm under a byte-run enum, lists
  the scalars of a sealed region the schema waived with
  `[allow_unverified_read]`, and spells a reserved member `reserved0`,
  as the drivers print them: png's `chunk.body_data` was listed as not
  selected. (26.1741)
- Both walkers name the variant, and no check, for a refusal of an arm
  or of anything it holds that is not a struct of its own, as 26.790 and
  the readers' `check` do: the C walker named the arm and its check, and
  a struct arm short of its least was the arm's in both. A counted run
  past 2^29 elements is `fits_frame` in the C walker, as below that
  count. (26.1740)
- The Python walker counts a measurement's depth from the root, as the C
  walker does: json's `[[[]` was BOUNDS past the ceiling the C walker
  declines it at. (26.1739)
- Both walkers measure a variant that states its size whatever its arms
  hold, as the four do: a sized arm's unended `while` run beside an arm
  of unmeasurable records was BOUNDS for the member after it, where the
  four say CONSTRAINT. (26.1738)
- Both walkers place nothing behind a varint inside a coded or sealed
  region, whose width is the codec's output, as the four decline it: a
  tag placed from the ciphertext refused edges' `sealed_self_sized`.
  (26.1737)
- Python reads a member through a sealed region's gate as 0 where the
  frame does not reach it, as C, C++ and Rust do: a `u16` with one byte
  left read that byte. (26.1689)
- The dissector says where no arm takes a discriminant, under `default:
  error` or no default, `<variant>_arm_selected`, over the
  discriminant's bytes: UNDECODED at WARN rather than MALFORMED, since
  the readers call it a message this build cannot read, not one that
  breaks a rule. It showed nothing. (26.1735)
- The dissector checks a delimited run's `[chars]` and `[matches]`, over
  its content, and the selected arm's, and holds a run to its
  `[encoding]`, `<member>_encoding`: an HTTP method with a byte past 0x7F
  or an MQTT topic with an overlong UTF-8 form was shown as well formed.
  (26.1733, 26.1734)
- The dissector marks a text number the readers refuse MALFORMED,
  `<member>_digits` where its bytes do not parse in its radix or pass its
  ceiling and `<member>_digits_minimal` where they are not its one
  `[minimal]` spelling: a JSON number of `1e` or `12.` was shown as well
  formed. (26.1732)
- The dissector marks a run that does not end as the readers require
  MALFORMED, `<member>_terminated`: a delimited member whose delimiter
  never comes, a run of records with no terminator, a `while` run the
  frame stops before its condition does. (26.1731)
- Both walkers refuse a tag's span over a counted run of records whose
  element the frame cuts, as C, C++, Rust and Python do: they summed the
  span up to the cut element. (26.1716)
- PicoLisp refuses a count in a sized arm the arm ends before, as the
  other readers do since 26.1683. (26.1742)
- Rust measures an element of a run in a sized arm within the arm, as
  the other readers do: one whose words ran out at the variant's end read
  past it and was BOUNDS. (26.1688)
- The C walker asks a run's `[ascending]` after its elements and an enum
  run's membership, as the four readers and the Python walker do: a run
  out of order whose later element named no arm was CONSTRAINT where they
  said VERSION. (26.1687)
- The Python walker names the variant for a refusal inside the run an arm
  holds, as the C walker does: DTLS's fragment of an unknown type was
  named by its own `type`. (26.1686)
- `required` says an arm's length and a run's arithmetic size as the
  message states them, as it says a lone field and a sized variant's
  size: `u8 b[align_up(n, 4)]` with `n` past 2^31 asked for 2^31 and a
  few bytes, in all four. (26.1685)
- The C walker counts a run whose length goes negative as holding no
  element, as 14.2b and every other reader do: BLE's `value[length - 1]`
  with a `length` of 0 was refused. (26.1684)
- C, C++, Rust and Python walk a run of records in the arm of a sized
  variant to the variant's end before validating its elements, as both
  walkers and every other run do: DTLS's handshake fragments, one breaking
  its rule and the next cut by the record's length, were CONSTRAINT where
  the walkers said BOUNDS, and `until ";"` with no `;` in the arm passed
  in C. (26.1683)
- The dissector marks a member the frame cuts short MALFORMED,
  `<member>_fits_frame`, as every reader refuses it: a run clamped to the
  frame's end, a nested struct, an arm, a number or a field past it were
  shown, or left out, without a word. (26.1702)
- The dissector marks a value `validate` refuses MALFORMED, one expert
  per check: `<member>_min`, `_max`, `_must_eq` (a run's stated bytes and
  a `preamble` too), `_enum_known` (a closed enum, a byte-order marker),
  `_must_be_zero` and `_must_be_one`. The value is shown as before. A
  BCD number narrower than its digits, the RTC's `bcd1 weekday [bits =
  3]`, reads as its digit rather than as 0. (26.1701)
- Rust divides a size by a field as 0 where the field is, before
  `validate`, also where the size holds a comparison: `(n > 0) * (n / d)`
  panicked on `d` of 0 where C, C++ and Python answered. (26.1704)
- The dissector marks a `minimal` number spelled longer than it needs
  MALFORMED, `<member>_spelling`, as every reader refuses it: MQTT 5's
  remaining length `ff 00` was shown as well formed. A run of numbers and a
  `tlv` region's tags and lengths are not checked yet. (26.1700)
- The dissector checks no checksum over a struct holding a number that
  cannot be read: flac's frame header with a coded number of 0xFF was
  called Bad where the readers refuse the sum. (26.1699)
- The dissector shows nothing after a run of fixed-size records the frame
  cuts short: `message`'s trailer was shown over the cut record's bytes.
  (26.1698)
- The dissector reads a comparison inside arithmetic or another comparison
  as 1 or 0: ext4's `first_block` rule held for every superblock, so
  tshark called both real file systems malformed. (26.1697)
- PicoLisp reads a fixed-point number as the integer stored, as every
  backend hands it out. (26.1696)
- PicoLisp reads a packed BCD number, `bcd2 seconds [bits = 7]` among
  them, and asks each digit a decimal one, as Python does. (26.1695)
- PicoLisp walks a run of structs that ends `before` a delimiter, and
  matroska's open cluster and the four structs holding one gain a
  `validate`. (26.1694)
- PicoLisp scans an arm of bytes to a delimiter, or a token set's word
  ended by one, as Python asks it: fuzznet's grants and permits and
  edges' delimited arms gain a `validate`. (26.1693)
- PicoLisp holds `u8 trailing[remaining] max 0` to no bytes left, as
  Python's `validate` does; a byte past the last member passed before,
  in bbq-predictor's bodies among others. (26.1692)
- PicoLisp asks a `coded` or `sealed` region as Python does, without
  decoding: its size, the size the message states, its interior put
  through a closed-form expansion, or the bytes to its delimiter; and a
  tag behind one is its bytes. 33 structs gain a `validate`. (26.1691)
- PicoLisp follows dnsname's pointers as Python does, through the whole
  message, and `name` and the ten structs holding one have a `validate`.
  (26.1690)

### Testing

- The walker's overlap count keys a run's first element as the drivers
  print it, `name[0]`, and a reserved member without its brackets, and a
  fill falling from 0xFF joins the probes, which the value differential
  now asks too: 2619 of the 2623 members C asks are compared, from 2607.
  (26.1736)
- The walker's differential asks each struct at its own minimum length
  and over its schema's vectors, not only at 128 bytes: ext4's superblock
  and FAT's boot sector are compared with C now, and the overlap is 2607
  of the 2623 members C asks, 99%, from 93%. (26.1730)
- The four-way drivers build for a covered variant with a run of records
  in an arm: they asked for the dirty bit of a tag none of the four can
  place, which no backend defines. (26.1715)
- The walker's differential asks each struct at its own minimum length
  and over its schema's vectors, not only at 128 bytes: ext4's superblock
  and FAT's boot sector are compared with C now, and the overlap is 2607
  of the 2623 members C asks, 99%, from 93%. (26.1730)

### Performance

- PicoLisp's walks cost what their runs do: a function that walks holds
  the message for its call, reading on from the tail it last reached, and
  a `[holds]` run's or sized variant's frame cuts the message short in
  place for the call rather than copying it. A run of 800 structs cost 11.7
  to 14.5 times what 200 did, and 3.9 to 4.1 times now; TLS's vectors
  cost 0.57 of what they did. The API is unchanged: a list of bytes in.
  (26.1725, 26.1726)
- PicoLisp's walk of a run of varints of a stated count, or to the
  frame's end, measures the message once rather than once per element:
  200 elements cost 6.2 times what 50 did, and 4.3 times now. (26.1709)
- The checks 1.19 and 1.20 added cost no vector of the corpus 1.05 times
  what 1.18 did in C, C++, Rust or Python, and no run shape they touched
  grows faster than its elements. (26.1710)

### Corpus

- `example/fat`: a FAT12 or FAT16 volume to its root directory, its table's
  twelve-bit entries crossing their middle byte and its kind switched on a
  cluster count, and FAT32's boot and FSInfo sectors, with volumes mtools
  wrote. (26.1703)

## Since 1.19

### Reading

- PicoLisp walks a run of varints of a stated count, `v x[2]`, each
  element whole, as Python holds it; it declined one before. (26.1682)
- Both walkers ask a `[remaining] max N` run's cap in member order, after
  the frame's own ceiling, which the image carries now: bbq-predictor's
  bodies were BOUNDS for the run where the four readers found the count
  first. And C, C++ and Python take the rest of the message as the frame
  of a struct a `max 0` run makes fixed, so a byte past it is refused.
  (26.1681)
- C, C++, Rust and Python hold the arm a covered variant selects to the
  frame before answering the span: openmlx4's `gph_section` declaring more
  dwords than the buffer holds had its CRC summed over what was there,
  where both walkers refused it. (26.1680)
- C, C++, Rust and Python hold a run of varints the schema counts,
  `lv pair[2]`, to the frame: a last element cut short validated. (26.1679)
- Both walkers measure a tag's covered span over its own struct's members:
  SSH's sealed packet ran through another struct's arms and refused a span
  the four readers answer. (26.1678)
- C and C++ saturate a run's bytes and an element's place at 2^32: a count
  of 0x40000001 32-byte elements placed what follows inside the frame, and
  element 0x08000000 was element 0. (26.1677)
- Both walkers hold a token arm to its set's spellings, as the four readers
  do: fuzznet's remote permit passed a word no rule spells. (26.1676)
- The four-way differential spells a struct a Python keyword names as the
  Python module does: fuzznet's `struct import` was compared by nothing.
  (26.1675)
- Both walkers divide a length by zero to 0, as the four readers do
  (26.1581): the Python walker's listing ended at an ext4 superblock with
  `blocks_per_group` 0, and the C walker called what followed malformed.
  (26.1675)
- PicoLisp validates a byte run ending `until " " | end`, as Python
  does; PNG's pCAL parameters validate. (26.1674)
- PicoLisp validates a run of structs ending `| end`, as Python does;
  ID3's tag validates. (26.1673)
- PicoLisp validates a `tlv` region that ends its struct, every item
  whole and admitted, as Python does; QUIC's transport parameters, X.509's
  items and protobuf's message validate. (26.1672)
- PicoLisp validates a run of varints a field counts or the frame ends,
  as Python does; WebAssembly's function section and HTTP/3's settings
  validate. (26.1671)
- PicoLisp validates a struct sized by `|`, `&` or `^`, as Python does;
  ID3's frames validate. (26.1670)
- PicoLisp holds a reserved variant arm, bytes or a pad, to its policy,
  as Python does. (26.1669)
- PicoLisp validates a sized variant with an `opaque` arm, the arm being
  its window, as Python does. (26.1668)
- PicoLisp validates a variant arm placed by `at`, in the message, as
  Python does; TIFF's entries, directories and file validate. (26.1667)
- PicoLisp validates a variant arm that is a run of structs, as Python
  walks it; DTLS's record and PNG's sPLT validate. (26.1666)
- PicoLisp refuses a discriminant no `case` of a variant without a
  `default` names, as Python does; ICMP's message validates. (26.1665)
- PicoLisp validates a `[remaining]` run of integers wider than a byte:
  whole elements, and a cap counted in elements, as Python does; DTLS's
  cipher suites and PNG's hIST validate. (26.1648)
- PicoLisp validates a run of `u16`s in UTF-16, as Python decodes it;
  pickle's wide string validates. (26.1654)
- PicoLisp's run of structs to a two-byte terminator stops where the
  terminator has no room, as Python's does: a frame ending in `\r` read one
  element more. (26.1655)
- PicoLisp reads a member a token set types, as its bytes, and validates
  it as one of the set's spellings where unknown ones are an error; HTTP's
  request line and SMTP's command validate. (26.1656)
- PicoLisp reads `u8 body[remaining]` with members of one size behind it,
  the frame less them, and what follows it. (26.1657)
- PicoLisp reads a run of bytes an enum types, and validates each as one
  of its members where unknown values are an error. (26.1658)
- PicoLisp reads a `[secret]` run, and erases nothing. (26.1659)
- PicoLisp validates a run holding a struct declared after it, as one
  declared before; DTLS's hello and handshake message, and TCP's and
  IPv4's headers, validate. (26.1660)
- PicoLisp reads a pinned run, `u8 body[used] [size = 16]`, and validates
  its length within the pin. (26.1661)
- PicoLisp asks a `[trim]` member's `[chars]` and `[matches]` of the
  trimmed value, as Python does, and validates a `[case_insensitive]` run;
  HTTP's header field and request head validate. (26.1662)
- PicoLisp validates a struct whose argument states `[min]` or `[max]`,
  asking nothing of the argument, as Python does; GPT's partition table
  and PNG's interlaced data validate. (26.1663)
- PicoLisp validates a `[remaining] max N` run of structs, held to its cap
  in bytes; PNG's palette validates. (26.1664)
- Rust refuses a member placed by `at` past the message where the
  offset passes 64 bits, as C, C++ and Python do: GPT's table at an
  `entries_lba` past 2^55 panicked with overflow checks and without
  them was read from offset 0. (26.1650)
- Rust holds a shift by a field of 32 to 52 as C does: the bound it was
  held against was an `i32` shifted as far, which panicked with overflow
  checks and without them let the product wrap, so ext4's table at a
  `log_block_size` past its `[max]` could be read from offset 0. (26.1651)
- C, C++ and Rust read a mask, a shift right or an `|` of fields whole
  and hold its result, as Python and the walkers read it: ext4's
  descriptors at a `feature_incompat` of 0x80000000 were measured 64
  bytes long, its held 0x7FFFFFFF having bit 7 set. (26.1652)
- C++ and Python hold a `reserved` run of elements wider than a byte to
  its pattern, as C and Rust do: PE's unwind padding, `reserved u16
  [code_count & 1]`, passed their `validate` nonzero. (26.1653)
- Python reads a text number led by more than 4300 zeros as its digits
  say, as C does; it refused one. (26.1649)
- PicoLisp reads an integer written in digits -- delimited, fixed-width,
  `[padded]`, signed, counted by a field or the frame -- and refuses what
  Python refuses: cpio's header, HTTP's chunk and SMTP's reply line are
  validated. A run of records ended by a two-byte terminator no longer
  takes the frame's last byte for an element. (26.1647)

## Since 1.18

### Reading

- A size or place that shifts by a field answers 0 for an amount of 64 or
  more, in every language, as the walkers do: ext4's table past
  `log_block_size`'s bound was placed by three readers and refused by
  Python, which built a number of billions of bits; C's shift was
  undefined. (26.1642)
- The dissector's shift by a field answers 0 for 64 or more too, so
  ext4's table past the bound is shown where the readers place it. (26.1642)
- The dissector checks GPT's `outside`, each entry's `u64` sectors against
  the usable range in `UInt64`, exact past 2^53 and 2^63; it was a comment.
  (26.1644)
- PicoLisp reads a member behind whitespace (`skip`), a peeked one
  among them: s-expressions are read and validated, and JSON's values
  measured and their arms selected; its numbers are not read. (26.1643)
- PicoLisp reads a `scaled` number exactly, as a significand and a power
  of ten, and refuses what Python refuses: JSON is validated. (26.1645)
- The dissector checks a rule one side of which may pass 2^64, where a
  sum, product or shift of unsigned numbers is all that passes: ext4's
  two bitmap rules and GPT's `entries_inside` were comments. (26.1646)

## Since 1.17

### Reading

- PicoLisp divides in a rule what cannot be below zero, by a constant or
  by a field, a zero divisor answering 0: SSH's packet is validated.
  (26.1633)
- PicoLisp shifts in a rule by a field, 0 for 64 or more: ext4's
  superblock is validated. (26.1634)
- PicoLisp measures `pad_to(n)`, its bytes held to zero: RIFF's chunks
  are read and the file validated. (26.1637)
- PicoLisp reads a run of self-measuring structs that take arguments:
  pcap's records, and the file is validated. (26.1638)
- PicoLisp states a size that sums a run or shifts by a field: Ogg's
  pages and GIF's colour tables are read and validated. (26.1639)
- PicoLisp hands an argument `min` and `max` -- pcapng's blocks are read
  and validated -- and holds a pad to the frame in its measure, as the
  other readers do. (26.1640)
- PicoLisp reads a variant's arm of a fixed count of numbers, and an arm
  in a marker's order: TIFF's and EXIF's entries. (26.1641)

### Test scaffolding

- `situc gen-tests --target picolisp` writes golden-vector tests over the
  PicoLisp accessors, run as `pil <name>_vectors.l -bye`, a field inside
  a nested struct included. (26.1635, 26.1636)

## Since 1.16

### Reading

- PicoLisp answers `situ_<s>_messages`: the names of the rules that hold
  of a message, every severity, as the other readers' `messages`. And a
  run of fixed-size structs to the frame's end spans what is left of the
  frame, as the other readers measure it, where a rule asks its size.
  (26.1631)
- PicoLisp adds up a run of bytes in a rule, `sum(run)`: fuzznet's
  records and JPEG's Huffman tables are validated, and their rules said.
  (26.1632)
- Python's `messages` takes a shift by 64 or more to be 0, as every other
  reader does: it computed the shift exactly, so on a frame past a field's
  `[max]` it answered otherwise and could build a number of billions of
  bits -- ext4's `blocks_per_group` over `log_block_size` 2^32 - 1 took
  half a gigabyte. (26.1630)

### The dissector

- A rule reading a signed field, or one of five to eight bytes, that stands
  after a member of varying size is checked: both were read by no rule
  there, and the rule was a comment. PNG's `empty_range` is now shown.
  (26.1621)
- A rule asking the size of one of the struct's members is checked, from
  the bytes the dissector walked across it: only `size` of the struct
  itself was read, and the rule was a comment. TLS's list lengths and
  fuzznet's `empty_name` are now shown. (26.1622)
- A rule counting the elements of a run whose elements hold no field the
  dissector reads as a number -- sixteen bytes of an address -- is checked;
  ICMPv6's `no_server` was a comment. (26.1623)
- A rule reading `offset(s)`, where the struct it is on sits in the
  message, is checked: FS2's `backwards`, a chain link pointing at or
  before itself, was a comment. (26.1624)
- A rule over a run's elements that reads a member through an element's
  arm of varying size is checked: only an arm of fixed size was read.
  GIF's `outside`, an image beyond the screen, was a comment. (26.1625)
- A member handed an argument that divides is shown: the dissector did not
  spell the argument and stepped over the member as bytes. MQTT's PUBLISH
  body, ext4's group descriptors and PNG's interlaced passes are shown,
  and a divisor of zero gives zero, as in the other readers. (26.1626)
- A variant at the end of its struct whose arm is a run to the end of the
  frame is shown: the whole variant was stepped over. Every ICMPv6 body,
  every ISO-BMFF box body and PNG's sPLT entries are shown. (26.1627)
- A rule over a run's elements that reads through an element's `default`
  arm is checked: DHCP's `short_identifier` was a comment. (26.1628)
- A rule summing a run whose place the data decides is checked: cpio's
  `sum_mismatch` over the file data after the name was a comment.
  (26.1629)

## Since 1.15

### Reading

- PicoLisp refuses a struct placed by `at` that measures shorter than it can
  be, as the other readers do: it held the rest of the message to the
  struct's least size, not the struct's own extent, and handed out the
  offset. (26.1618)
- A member placed by `at` an expression that reads a `parameter` declared
  after a member of varying size is read in every language: C called an
  offset function the parameter has none of, and did not compile, and
  C++, Rust and Python refused where the frame ended before the
  parameter's nominal place, which takes no bytes. (26.1616)
- A struct carried where no holder its member counts from is, is refused
  by name: "`h` is a `head`, which counts from the `link` it is carried
  in, and `loose` carries it in no `link`", where the refusal named
  `link_start`, which nobody wrote. (26.1616)
- PicoLisp reads a field typed by a byte-run enum, PNG's `chunk_type :
  u8[4]`, as its bytes and `:word`, the run read first byte most
  significant, and a variant switches on it; a closed one is held to its
  members. It declined each, and so read no PNG chunk. (26.1613)
- PicoLisp reads an arm of a sized variant whose struct it cannot measure
  alone: the arm is the window. (26.1613)
- PicoLisp joins: `situ_png_file_chunks:join` is the IDAT stream, as in
  the other four, and NIL past the join's `[max]`. (26.1613)

### Building

- PicoLisp builds a struct whose byte order an endian marker states: it takes
  the marker's value, writes the marker as it stands and each member in the
  order it says, and a member of fixed value there as the schema's, as
  Python's builder does: TIFF's header and a pcap record, whose order is
  its argument, first. (26.1611)
- PicoLisp builds a struct whose only attribute is `[endian = big]` or
  `[endian = little]`; it declined any struct attribute. (26.1611)

### The dissector

- A `join` is shown as a data source of its own, as Wireshark shows a
  reassembled stream: PNG's IDAT bodies joined in order, `png_file.chunks.join`,
  and nothing past the join's `[max]`. (26.1620)
- A generated Wireshark dissector counts `at E from a` from a struct the
  member is carried in: the struct hands down where it starts in the
  message, `tvb:offset()` less the outermost dissector's, and the member is
  read there, in the message. It declined the member and every struct
  between. (26.1610)
- So `example/tiff`'s dissector shows every value an entry points at, read
  where its offset says from the TIFF header, the file alone or carried in
  UDP. A struct of no bytes in an arm is called where it places members,
  and an arm placed `at E from s` or `from a` is read where it says; both
  were stepped over. (26.1610)
- A place or a count the message puts out of reach shows nothing and raises
  nothing: a run placed past the message was shown with a negative length,
  a u64 place above 2^53 raised in Wireshark, and a u64 count of wide
  elements wrapped past 2^63, so the walk after it read before the frame.
  (26.1619)
- A struct holding a member placed by `at` measures without it, as every
  reader does: a chain of sections counted each next section into its
  own extent, so whatever followed a chain was placed past the message,
  and `edges`' `located_tail` measured two bytes too long. (26.1617)
- A bit field of a struct carried in another is read where it sits in the
  message: GIF's screen flags were read at the screen's own offset 4, in
  the file's version, so the dissector counted no global colour table.
  And a size, place or rule may shift by a field, compare and join
  conditions, and name a member of a member, as the readers do: GIF's
  colour tables, and so every block after them, are dissected, where the
  dissector stopped at the first; ext4's group table is placed. (26.1615)
- A member placed by `at` an expression, or by a field wider than four
  bytes, is dissected: ELF64's program and section headers, GPT's partition
  table at `header.entries_lba * sector`, ZIP64's central directory. Each
  was a comment saying it could not be read. (26.1614)
- A member placed by a bare `at E` is read E bytes into the message, as
  every reader reads it, in a struct the dissector reaches inside another:
  it was read E bytes into that struct, and then not at all where that was
  past its end. A chain of them in an arm is followed, as deep as the
  struct's `[limit]` and no further, a cycle too: `edges.linked_list`,
  openmlx4's `fs2` image sections. BMP's pixels and ZIP's central directory
  read as before. (26.1612)
- An argument that is a comparison, `far = count * 4 > 4`, is handed as 1
  or 0, as in C; the dissector handed Lua's boolean, and it raised. (26.1610)

## Since 1.14

### Reading

- PicoLisp reads a field whose byte order a marker states, in its struct
  or handed in as an argument: TIFF's header, directory and entries, and
  pcap's header and records, where it declined each. (26.1609)
- PicoLisp reads the marker itself and validates a struct with one, holding
  the marker to the values it declares. (26.1609)
- PicoLisp counts `at E from a` from a struct the member is carried in,
  through the structs between and a run of them, where it declined each.
  (26.1601)

## Since 1.13

### Examples

- `example/tiff` counts its first directory from the TIFF header, `at
  ifd_offset from tiff_file`, so a TIFF carried in a message, as EXIF is in a
  JPEG, is read where it is. A .tif reads as before. (26.1605)
- `example/tiff` reads every entry's value, `far`: in its four bytes or at
  the offset they hold, by type and count. `ifd` and `ifd_entry` take the
  header's start, `tiff_file_start`, in their readers and builders; a .tif
  passes 0. (26.1606)

### Tools

- `situc dump-ast --format source` prints `at E from S` as written, where
  1.13 printed the parameters a holder's start is handed down through.
  (26.1608)

### Building

- A struct holding a variant of no bytes beside another keeps a builder per
  arm of the other, where it had one taking every arm as a value. A struct
  with a member counted from a holder has no builder: what it would place is
  outside the bytes it writes. (26.1606)
- C and C++ cast `offset(s)` handed to a holder's unsigned start, which clang
  refused as a sign change. (26.1606)

### Judging

- A run of structs whose only refusal is inside a variant arm is validated
  in C++, Rust and Python, as C and both walkers always did: an arm's `[max]`,
  or a member it places by `at` outside the message, passed in those three.
  The refusal now names the variant, as C's does. Rust's arm check is a block
  with a statement per refusal rather than one `match` line each. (26.1602)
- An argument that reads a member placed by `at` is refused, as a length, a
  rule and an offset reading one already were: C handed on its value and
  Python its bytes. No schema in the tree did. (26.1603)
- `at E from S` inside a namespace, imported or written there, counts from
  the block's `S`; 1.13 refused it, saying `S` names no struct. So does an
  argument naming a constant of the block, `p(k = WIDE) q`, a sized
  variant's size and a peek's distance from the end. (26.1604)
- An arm placed by `at` in a struct whose discriminant is a parameter
  compiles in C, which passed the parameter twice, and validates in Rust,
  which called a `validate_in` the arm's struct need not have. (26.1607)
- C++ writes `validate_below()` beside `check_below()` for a struct in a
  recursion cycle, as it writes `validate()` beside `check()`. (26.1602)
- Rust's accessor for a member counted from its own struct wraps the offset
  in one pair of parentheses, which rustc warned of. (26.1605)

## Since 1.12

### Placing

- `at E from s` places a member `E` bytes from where its own struct `s`
  begins rather than from the message: right wherever the struct is carried.
  A second reading of the struct's own bytes, `tos old at 1 from ip`, keeps
  the struct's builder. In all five languages, both walkers and the
  dissector. (26.1600)
- `at E from a` where `a` is a struct the member is carried in, through any
  structs and runs between: each takes `a`'s start as a parameter,
  `a_start`, and hands it on. In C, C++, Rust, Python and both walkers;
  PicoLisp and the dissector decline the structs between, by name. (26.1601)

## Since 1.11

### Building

- `situc build` names each run `validate` does not look into, one whose
  elements' codec states no length, where only the generated code's comment
  did. (26.1598)
- `situc map` and `situc build` warn of a member `at` a constant in a struct
  another holds away from the message's start, where it reads that struct's
  bytes: IPv4's `tos at 1` behind Ethernet reads the link header. (26.1599)
- An output or input path that cannot be used is a sentence and not a
  traceback. (26.1598)

## Since 1.10

### Framing

- `required` returns for a delimited run whose element takes no bytes, as one
  whose length the message hands it as zero: it never did, in C, C++, Rust or
  Python, on any message that put bytes other than the delimiter there.
  Regenerate where a schema has such a run. A counted run of such elements
  ends at the first, where it went round once for each one declared. (26.1592)

### Accessors

- An arm, or a nested struct, whose own struct has a `parameter` below it is
  refused where it is too short for its fixed members. A variant that states
  its size handed one out, and a C or C++ getter asked before `validate` read
  past the message: MQTT's PUBLISH of no length, `30 00`. `validate` refused
  it all along. Regenerate where a caller may not validate first. (26.1595)

- Python counts no element of a `[remaining]` run whose fixed members the frame
  does not hold, where a member behind them made it seem to fit. (26.1596)
- PicoLisp reads `u8 far[remaining] at off` from `off` to the message's end; it
  was nothing wherever `off` is not 0. (26.1596)

### Checks

- C++'s `validate` checks a nested struct behind a run of structs that ends at
  a delimiter or by its own condition. The check was dropped with the run's,
  so it accepted what the other languages refuse. No schema among the examples
  or the known consumers lost one. (26.1597)

### Variants

- A bare `default: opaque;` is as long as what is left of the frame, as
  `default: u8 rest[remaining];` is. A struct with one was measured by no
  reader: a run of it had no accessor, `validate` said OK of more elements
  than the frame holds, and one ended by a delimiter did not compile. Both
  walkers took the arm for nothing. (26.1593)

### Layout

- A run of a struct nothing can measure, one with an arm that pads behind a
  length the message sets, is refused by name. `validate` said OK of it
  without looking, in C, C++, Rust and Python. (26.1594)
- A struct whose `[remaining]` run is placed by `at` does not take the rest of
  the frame it is in: what follows it was refused as having no bytes.
  (26.1592)

## Since 1.09

### Licence

- situ is GPL-3.0-or-later. Generated code, and the files under `runtime/` it
  needs, may be used under any terms; `walker/` may not. `LICENSE` and
  `LICENSE-EXCEPTION` have the text.

### Installed

- The Debian package compiles `situc` when it is installed. Each run compiled
  all of it again, ten times what the work itself took.

### Layout

- A `[remaining]` run of a struct that takes no bytes is refused, where every
  reader divided by the element's size of zero. (26.1588)

### Framing

- C's `required` finds a delimited member where the struct also has one placed
  by `at`. It searched from the wrong byte, so it asked for more of a message
  that was whole, or took a later delimiter for the member's. C++, Rust and
  Python were right. (26.1589)

### Rules

- `s.run[N].member` in a `when` may stand in arithmetic, beside a member or
  another position, or alone as a truth; each crashed `situc build`. Compared
  with a total over a run it is refused by name. (26.1587)
- A rule over a run of a stated number behind a member the data sizes compiles
  in C++, Rust and Python. (26.1587)

### The walkers

- Both walkers judge a struct with a run placed by `at` as the generated
  readers do, wherever it lands: at an offset past 2^29 bytes the C walker
  said BOUNDS, and before the message's start both did. (26.1591)
- A variant of a stated size the frame does not hold is BOUNDS to both, where
  a value naming no arm came first. (26.1591)

### PicoLisp

- A member placed by `at` is read: a struct's offset with what it is handed
  beside it, and a run's bytes. ZIP's and ZIP64's directory, GPT's table,
  ELF's program and section headers and a bitmap's pixels. (26.1586)

### Recursive structs

- Python's readers raise `DepthError` where the interpreter's frames run out
  before `[depth]` or `[limit]` does, where `RecursionError` left `validate`,
  `required` and the accessors. (26.1585)
- `situc build` says how much stack a recursion may take in C, C++ and Rust
  where its bound makes that more than a megabyte. (26.1585)

## Since 1.08

### Messages judged differently

- A variant that states its size holds every arm to it: a number, or a run of
  them, longer than `body[size]` says is SITU_ERR_BOUNDS from `validate` and
  from its accessor, where both read on into what follows the variant. A struct
  arm was already. (26.1573)
- `validate` refuses a varint its schema calls `minimal` where it is spelled in
  more bytes than it needs, with SITU_ERR_CONSTRAINT, in every reader: only the
  getter did. So do the cursors of a `tlv` region whose tag or length is such
  a varint. DER's lengths, WebSocket's, Bitcoin's and MQTT 5's are the corpus's.
  (26.1572)

### Codecs

- `situc gen-derived --inline` writes `<name>_derived.h`, the derived codecs
  as static inline functions: included before `<name>.h` or `<name>.hpp`, a
  generated check is compiled with its codec without link-time optimisation.
  An IPv4 header's in 118 instructions where the linked form takes 237.
  (26.1568)

### Rules

- `all(a, b in s.run: ...)`, `any` and `count` ask each element beside the one
  before it, and `sum(r in s.run: r.size)` adds the elements up, in every
  reader. (26.1571)
- A `when` may read a named constant, `s.len > max_len`, which was refused as a
  second message. A rule over a run whose elements take arguments compiles in
  C, C++ and Rust. (26.1571)
- Two rules or more over one run are asked in one walk of it, in C, C++, Rust
  and Python, where each walked the run by itself: a CONNACK's properties in
  MQTT 5 in a sixth of the instructions, and a smaller object. The answers are
  the same. (26.1570)
- Python's `validate` reads a variant's discriminant once and not once an arm;
  with the rule above, those properties in 3.4 ms where 14.1. (26.1570)
- `after(x in s.run: later, earlier)` in a `when`: an element of one kind
  behind one of another, up to eight in a chain, in the four languages, both
  walkers and the dissector. (26.1569)
- A `when` reads a member of an element's arm handed arguments, where the
  arguments size nothing before it: DHCP's option length. (26.1575)
- A rule over a run of a stated number, `item items[4]`, compiles in C, C++,
  Rust and Python, which asked such a run for a count it does not have.
  (26.1576)
- Both walkers take an argument outside its parameter's `[min]` or `[max]`,
  as the four readers do: the bound is the solver's, and `validate` reads the
  message (26.805). They refused one. (26.1584)
- A generated Wireshark dissector registers its experts under `situ.`, as its
  fields: `situ.png_file.palette_too_long` where it was
  `png_file.palette_too_long`.
  ICMPv6's `icmpv6.code` was Wireshark's own, and the file did not load.
  (26.1583)
- A size, count or place divided by a field is 0 where the field is, before
  `validate` refuses the message, in C, C++, Rust, Python and PicoLisp, as
  the walkers already answered: an accessor asked first divided by zero,
  SIGFPE in C and C++ and a panic in Rust. (26.1581)
- A variant whose stated size reads `remaining` is refused by name, where
  `situc build` crashed in every language: leave the size out. (26.1578)
- A rule over a run reads a scalar of a nested struct of the run's owner,
  `gif.screen.width`, and a rule over a `while` run the data places compiles
  in C++, Rust and Python. (26.1577)

### Examples

- `example/png` holds a file's chunks to their order: a palette behind image
  data or a second one, image data in two stretches and a chunk behind IEND are
  refused, an ancillary chunk out of its place warned of. (26.1569)
- `example/zip` refuses a central directory whose entries state more bytes
  than stand before it, as an overlapping zip bomb's do (CVE-2019-13232); the
  directory takes a second argument, `before`, for it. `example/pe` refuses
  sections out of order or over one another, and `example/tiff` warns of a
  directory out of order. (26.1571)
- `example/tls` refuses a ClientHello whose `pre_shared_key` is not its last
  extension, and `example/wasm` a section repeated or out of its order.
  (26.1569)
- `example/dhcp`: a DHCP message and its options, each held to the length it
  states, with an exchange udhcpc and dhclient had with dnsmasq. (26.1575)
- `example/gpt`: the GUID partition table, its header held to what the
  kernel asks of one, with tables sfdisk and sgdisk wrote. (26.1576)
- `example/icmpv6`: ICMPv6 and neighbour discovery, an option's length of
  zero refused and a DNS servers option of even length too (CVE-2020-16898),
  with what Linux and dnsmasq wrote. (26.1578)
- `example/ext4`: the superblock and group descriptors, held to the kernel's
  checks before it mounts, with images mke2fs wrote. (26.1582)
- `example/jpeg`: a baseline JPEG to its end, each segment framed by its
  length and a Huffman table held to its counts, with files Pillow and
  ImageMagick wrote. (26.1580)
- `example/gif`: GIF 89a to its trailer, colour tables sized as their bits
  say and the LZW code size held to what a decoder holds, with files Pillow
  and ImageMagick wrote. (26.1577)

### Rust

- A struct named `option` compiles in Rust beside a getter that returns an
  `Option`, an enum's: the module spells the prelude's by its path. The
  struct keeps its name. (26.1579)
- A struct or enum named `result` or `error` is `Result0` or `Error0`, where it
  collided with the runtime's types every module imports and did not compile.
  An enum's members keep their names. (26.1575)

### Builders

- C, C++, Rust and Python build a variant's arm of one number in a frame its
  length field states, writing the number's width: C's did not compile and the
  other three wrote no builder for it. (26.1575)

### situ-edit-gui

- Edit > Find looks for a field by its name, value or note, and Ctrl+C copies
  the rows chosen. Told to stop by a logout or Ctrl-C, it asks about unsaved
  bytes as closing the window does. On TDE it has the desktop's own font.

### PicoLisp

- `validate` asks a `when`'s rules over a run's elements, `[fills_frame]`,
  `[encoding = utf8]` and `ascii`, `[matches]`, and a variant's scalar arms'
  bounds; a variant that states its size is read, its arm in the message
  `:frame` hands out. 412 of the corpus's 643 structs have a `validate` where
  332 had. (26.1574)

## Since 1.07

### Codecs

- The Internet checksum sums its bytes as memory in C and Rust, where it read
  each through a test of the hole and the two spans: a 20-byte IPv4 header
  in 98 instructions where it took 128 with LTO, 209 where 319 without.
  The same results. (26.1566)
- C's and Rust's CRCs and byte sums likewise: CRC-32 over 1500 bytes,
  called from the generated check without LTO, in 12.2 thousand
  instructions where 28.7 in C. (26.1567)

## Since 1.06

### situ-edit and situ-edit-gui

- A variant's arm that is a run of bytes shows them and writes them, at
  another length too, where its row showed only the arm's name. (26.1564)

### PicoLisp

- An element of a fixed-size run whose count the data states is held to
  the frame, as one with a stated count was and as every other reader's
  is. (26.1563)
- A member named like a function its struct has moves to a trailing `_`, as
  in C++, Rust and Python: ELF's `situ_section_header_size_`, PE's
  `situ_data_directory_size_` and PNG's `situ_icc_tag_size_` are the members,
  and `situ_section_header_size` is the struct's size again. It had been
  defined twice, and PicoLisp kept the member's. Rename a call to the member.
  (26.1559)
- A struct with no `validate` says why in the line where it would be: the
  member it cannot read, the attribute it does not check. (26.1560)

### Python

- A zlib stream with bytes after its trailer is refused as "bytes after the
  stream", as raw deflate says it, not as a wrong Adler-32.
- An element of a fixed-size run past its frame raises `BoundsError`, as C,
  C++ and Rust refuse it: Python read it from the bytes after the frame
  when the count claimed more than the frame held. (26.1563)

### Relations

- A relation's rule reads a member of a run element's variant arm,
  `x.body.share.id`, false where another arm is there. (26.1561)
- A relation's rule may hold rules over runs inside it, `all(x in r.exts:
  ... any(e in h.exts: ... any(g in e.body.groups.all: ...)))`, each walked
  per element of the one around it; a run may be an enclosing element's or
  in its arm. A `when` still holds one. (26.1562)

### Examples

- `example/tls`: an extension's body is a variant on its kind, supported
  groups typed (an extension's `data` is `body.data` now); the ServerHello
  has extensions of its own, the key share typed; `chose_offered_group`
  refuses a key share in a group the client did not offer
  (CVE-2026-25832). (26.1562)
- `example/tls`: signature algorithms typed; `chose_offered_signature`
  refuses a TLS 1.2 ServerKeyExchange signed with an algorithm the client
  did not list (CVE-2026-25834). (26.1565)

### Imports and namespaces

- An `import` inside `namespace n { }` brings the file in under `n`: two
  versions of one protocol, TLS and DTLS, MQTT and MQTT 5, are read side by
  side as `tls::record` and `dtls::record`. What those files import from
  `std` arrives once, at the top. (26.1558)
- A `when` inside a namespace is read: it named a struct the namespace had
  renamed and was refused as unknown. Its name is the namespace's too.
- A file holding both an import and a namespace block no longer crashes.
- Python and C++ build a namespaced struct read as a run to the frame's end,
  and Python one a region holds and a codec's decoder.
- Rust builds a codec, a CRC table and a token set declared in a namespace:
  it wrote `pub fn zz::internet_checksum`. So does `gen-codec-tests`' C.
- `situc verify` and `gen-tests` take vectors naming a namespaced struct,
  `tls::record`: verify found no such struct, and the suites did not compile.
- A struct with an `endian_marker` field reads in a namespace: pcap and TIFF
  were refused, the marker looked for under the field's plain name.

## Since 1.05

### situ-edit-gui

- A message's text is shown as written in the window's header and tooltips: a
  value or a file name that looked like markup was styled by Qt. qtkit and
  qtty move to their newer pins, which bring it and Android's Back mended.

### Python

- A run of fixed records has `<run>_table()`, every element as a tuple in one
  call, some 25 times faster than a view at a time. (26.1550)

### Examples


- `example/png`: `interlaced_data`, an interlaced image's inflated bytes as its
  seven passes. (26.1557)

### Tags and checksums

- A tag or checksum covering a region followed by a member placed by `at`
  covers the region's bytes: C did not compile it, and C++, Rust and Python
  summed up to the located member's offset. A located member between two
  covered regions no longer keeps them from being one span. (26.1556)

### Rules

- Rust: a rule using a truth as a number, `(a > 9) + 1` or `any(...) == 1`,
  compiles. (26.1552)
- A float in a rule, a size or a discriminant is refused, as section 10 always
  said; each reader had read it its own way. A varint read once before a rule's
  walk, or through an arm, is refused too, where some builds crashed.
  (26.1554, 26.1555)
- A `when` may read a member of its struct's own variant arm, `m.body.frame.x`;
  a comparison that reads an arm not there is false. (26.1551)
- A rule's body may read a member of each element's own arm,
  `c.body.fctl.x`; a comparison that reads an arm not there is false.
  `example/png` refuses an animation's frame outside the image. (26.1548)
- C walker: a `u64` past 2^63 that a relation compares, or a rule reads beside
  its run, is no longer taken for a negative number. (26.1549)

## Since 1.04

### situ-edit and situ-edit-gui

- The message's bytes are shown under its fields in the window, the chosen
  field's marked and a byte clicked choosing its field; `--at OFFSET` starts
  on one. `situ-edit --bytes` prints them. A `[secret]` field's are never
  among them. (26.1527)
- A nested struct that takes arguments opens, with what its parent hands it:
  an MQTT publish, a DNS record's data. With `--within`, `--arg` is now the
  outermost struct's and the window's own are not given. (26.1526)
- The window opens the arm a variant holds, a PNG's text chunk: it was
  refused. (26.1526)
- A byte field changes length where a varint sizes it, the varint taking
  another byte where it has to, in a variant's arm, and where a delimiter
  ends it, the delimiter kept. (26.1526, 26.1529)
- The options of a CoAP message and other tag-length-value runs can be
  written, and a byte-order marker or a sealed region no longer offers an
  editor that refuses every value. (26.1529)
- Rows are as tall as their text and margins 4 pixels, and a long value no
  longer pushes what a write costs and the note out of sight: it is cut where
  they begin, whole in its tooltip and its editor. (26.1525)

### Rules

- A `when` may read into a sealed region of its struct, beside the fields
  outside it: it is asked when the region is opened, and refused there. It was
  an error. (26.1533)
- `example/ssh` is new. (26.1533)
- `example/dtls` has the handshake before there are keys, and the record with a
  connection ID; `example/tls` a pre-shared key's two messages;
  `example/http2` ALTSVC, which was `other`. (26.1537, 26.1539)

- A `parameter` may be typed by an enum, and a `switch` over it has to name
  every member. (26.1547)
- A `let` may read a `parameter` of its struct. (26.1545)
- `example/ipv4` refuses a total length shorter than the header it counts.
  (26.1544)

- `example/pe`: the optional header's and a section's every field, where three
  runs of bytes held them (`linker_to_base`, `alignments_to_heap` and
  `relocations_to_flags` are gone). An image aligned more coarsely in the file
  than in memory is refused, as Windows' loader does. (26.1516)

### Names and arguments

- C++, Rust: a struct with a sealed region that an argument places or sizes
  compiles, and its gate has `view()`. C: so does one nested in another.
  (26.1539)
- C: a varint or a text number placed by an arm the struct's argument chooses
  compiles; its accessors were written without the argument. Headers that
  compiled are unchanged. (26.1535)
- Python: a struct named `property` or `classmethod` can be imported.
  (26.1535)
- `example/mqtt5` is new. `example/mqtt` refuses text and topics not UTF-8, an
  empty SUBSCRIBE, SUBACK or UNSUBSCRIBE, and flags a packet does not have.
  (26.1535)

### Imports

- Two imported files may declare the same thing alike, an empty struct or the
  Internet checksum, where it was declared more than once. One that differs, in
  its byte order or in the rules about it too, is refused still. (26.1543)
- `example/udp`: its codec is `udp_checksum`, it being another sum than the
  `internet_checksum` of the rest. `example/ipv4` and `example/tcp`: their
  `option_list` are `ipv4_option_list` and `tcp_option_list`. (26.1543)

### Framing and tags

- A tag over an `authenticated` header of no fixed length and the region sealed
  after it states what it covers, and so can be computed, checked and built;
  every language declined it. C++, Rust, Python: a sealed record that takes
  arguments has a builder and an unsealer. (26.1542)
- A struct whose variant `remaining` chooses has no `required`, as a run that
  ends by it had none: NTP's datagram was called whole at 48 bytes with its
  authenticator still to come. (26.1541)
- `situc map`: the members of a struct placed by `at`, and of a run's elements
  in a nested struct, are given from that struct or element. They had the
  offset of whatever is written next. (26.1541)

### Text

- `[encoding]` is checked on every run that states one. C passed malformed text
  behind a member of no fixed size; C++, Rust and Python passed it in an arm
  where the message states the length; 16-bit text behind such a member passed
  in all four. Messages are refused that were taken. (26.1540)

### Variants

- C++: a variant that states its size with arithmetic, `body[n * 4]`, is
  measured in 64 bits. It was computed in its fields' types, and a message
  whose size wrapped to a small one was taken, body unread, where every other
  reader refuses it. Regenerate. (26.1536)
- C and Rust: `required` no longer overflows over such a size of a `u64`.
  (26.1536)

- An arm holding `x[remaining]` of elements wider than a byte, in a variant
  that states no size, is refused with BOUNDS where a partial element is left,
  in every reader: such a run was held to it everywhere else. (26.1534)
- `example/png` types ten more chunks, and refuses a chunk longer than its
  fixed body. (26.1534)

### Decompression

- situ generates deflate, zlib and LZ4 block decoders: `kernel = lz77(code =
  deflate)` and `impl ... derived` in place of the caller's `extern`. In C and
  C++ they are in `gen-derived`'s file; in Python `<region>_decode()` needs no
  argument then, and takes one still. (26.1532)
- A region that states its bytes may hold a size declared behind it, gzip's
  `isize`: `example/gzip` inflates. (26.1532)
- `example/zip` and `example/png` are bound to the generated decoder:
  `zip_inflate` and `png_inflate` are no longer called. (26.1532)

### Builders

- C: an arm chosen by a byte peeked at, where it is no struct, is refused when
  its bytes begin as another arm: it was built as that one. (26.1531)
- An arm holding rows to the end of a body that states its size is built, with
  that size in bytes; it was given the count, and every message refused. One
  holding a run of wider numbers is built too. (26.1531)

### C++, Rust and Python builders

- A checksum narrower than a byte, a run of varints and the varint counting it,
  and reserved bytes the schema leaves open are written, as C wrote them: USB's
  token, QUIC's settings, WASM's function section and radiotap's present word
  have a builder in each. (26.1530)

### C++ and Python

- `check` and `validate` ask a run the message places whether it fits once and
  not twice, and in Python a read behind members of varying length finds its
  place once: about half the work for both. (26.1528)

### PicoLisp

- A member behind one that skips what is ahead of it, a JSON key after
  whitespace, has no getter: it was read that many bytes early. (26.1505)
- Reading a struct with many members of varying length no longer takes twice
  as long for each: a `validate` of 14 ms takes 0.06. (26.1505)
- `--target picolisp` reads a run of structs a delimiter or the frame ends, a
  `peek` ahead of the variant it chooses, and structs that hold themselves: all of
  `example/cbor`. A struct with a byte run a delimiter ends, or with
  `[allow_straddle]`, has a `validate`. (26.1505)
- A struct with `parameter`s is read in PicoLisp, each of its functions taking
  them last: `(situ_a_data_data Msg At Size)`. (26.1505)
- A struct or an arm of no bytes behind fields the frame cuts short is at the
  frame's end in PicoLisp, as in the others, and not past it. (26.1505)
- A fixed array of bytes behind a run that the frame cuts short reads as none
  in PicoLisp, as in the others, rather than as its first few. (26.1505)
- `validate` asks a struct's `when ... refuse`, and a run's `[chars]` and
  `[holds]`, in PicoLisp, and a checksum or signature reads as its bytes.
  (26.1505)

## Since 1.03

### A sealed region is read only through its gate

- Before the tag verified, the plain view handed out a run's elements inside
  a sealed region (C++, Rust, Python; a `while` run in C), an `opaque`
  member's bytes (C) and a fixed-width text number's value (C++, Rust,
  Python). They are gone from it. A struct, a run of structs, a variant or a
  delimited member there is read through the gate's `inside`, the interior as
  a struct, and its constraints are checked by the open, which no reader did;
  in a waived region, by `validate`. (26.1524)
- A variant in a sealed region that a field outside it chooses, where an arm's
  size varies, generates code that builds and runs; none did. (26.1524)

### A message is judged otherwise

- A `when`, a relation's `must` and a run's `while` condition compute over
  whole numbers in C, C++ and Rust, as in Python and the walkers. They
  wrapped: `offset + size <= total` over `u32`s held for an offset near
  2^32, so `example/png` accepted an ICC tag far outside its profile, and
  `a - b > 5` held where `a` was less than `b`. Regenerate. (26.1490)
- A rule whose arithmetic may need more than 127 bits is refused; a `u64`
  compared with a signed field in a `when` compiles. (26.1490)
- The dissector reads a signed field of up to four bytes as signed in a rule
  or a length, evaluates rules with `&`, `|` and shifts, and leaves out, with
  a comment, one that 64 bits cannot compute. (26.1490)
- The walkers read a constant of 2^63 or more in a rule as itself rather than
  as a negative number. Repack images that have one. (26.1490)

### A C function takes other parameters

- A struct with `parameter`s: its C view holds them. `<s>_view_t` is made by
  `<s>_view`, which takes them, or handed out by a parent filled in, and every
  accessor takes it in place of a `situ_view_t` and the arguments behind it:
  `f(view, a, b)` becomes `f(view)`, and a child's `situ_view_t` becomes its
  `<s>_view_t`. Schemas and messages do not change. (26.1521)

### A schema that did not build

- A relation one of whose messages takes a `parameter`: 1.03's C++, Rust and
  Python did not compile, for a `rel_<name>_bytes` that could not be handed
  the argument; it is left out there. C, which refused such a relation, has
  its predicate and its conversation table. (26.1522, 26.1523)

### The examples a build may import

- `ipv4`, `ethernet`, `arp` and `dns` accept a protocol, EtherType,
  operation, opcode or response code they do not name, where `validate`
  refused it: a caller that switches on one needs a default. Their structs
  are no longer `canonical`. `tls`, `dtls` and `bmp` name the values they
  had left out and refuse the rest as before. (26.1520)

### PicoLisp

- `--target picolisp` reads bit fields, varints in every encoding, runs
  sized by arithmetic or wider than a byte, runs of structs that measure
  themselves or end by a condition, and variants, passes over reserved
  bytes, and gives `validate` to about twice the structs, asking nested
  ones. Its builder packs bit fields. A nested struct shorter than its
  minimum is NIL. (26.1505)
- A struct an `invariant` reads has no PicoLisp `validate` or builder: 1.03's
  did not ask the invariant. (26.1505)
- A member behind a run and a member `at` an offset, or behind a `peek`, is
  read where it stands in PicoLisp: 1.03 read it that many bytes late.
  (26.1505)

## Since 1.02

### A message is refused that was accepted

- A conversation key is a plain field of each message. `must a.ack == s.seq
  + 1` was taken for a key part and its `+ 1` dropped, so every language's
  table and driver refused the right reply and accepted a wrong one; it is a
  rule now. (26.1517)
- A driver (`--layer drive`) asks a reply the relation's rules beyond its
  key -- a comparison, an equation, `any` over a run -- before it ends an
  exchange. A reply that breaks one is refused and the exchange stays open.
  The request must lie inside the bytes handed for the resend, or tracking
  it is refused; one tracked by key or by id is not asked. A relation of
  equalities alone generates what it did. (26.1518, 26.1519)
- A `coded` region holding one struct: the decode validates that struct over
  what the decoder produced. (26.1509)
- A checksum over a variant that states its size: the size is held to the
  frame before anything is summed, where a chunk claiming more than the
  message holds was summed over what was there. (26.1489)

### A message is accepted that was refused

- `t x[remaining] max N` caps elements, as the walkers read it: the four
  languages compared the bytes left with N, so a run of three-byte entries
  capped at 256 refused any past 85. (0059)

### A field reads as a different value

- C and C++ shift a literal, and a field in a `when`, in 64 bits: `1 << e`
  was an `int`, wrong past 31, where Rust and Python were right. (26.1490)
- `required` of a struct with a variant that states its size asked for too
  many bytes before its length could be read. (26.1492)

### A schema is refused that was accepted

- `a & b == c`, which reads `a & (b == c)` as C does and so guarded nothing:
  say which with parentheses. The same beside `|` and `^`. (26.1501)
- A rule over a run's elements whose arithmetic the languages would not agree
  on -- a shift that may reach 64 -- as a `when` already was. (26.1488)

### A struct grew

- `situ_sealing_t` in C and C++ has `key` and `key_len`, and Rust's and
  Python's `Sealing` has `key`: the key itself where a schema names one the
  caller holds, empty otherwise. Generated code and `situ.h` must come from
  one `situc`. (26.1512)
- A driver's slot, where its relation has rules beyond its key: three
  fields, eight bytes of fuzznet's C slot, for storage sized by hand.
  (26.1518)

### Accessors that came

- `--arena`: an owned C struct copied into memory the caller supplies and
  frees whole. (26.1510, 26.1513, 26.1514)
- `follow`, a pointer chain walked backward within a stated bound; `join`, a
  stream cut over many records put back together; `grammar` and `matches`,
  a run's bytes held to a regular grammar; `[size]` and `[max]` on a
  compressed region. (26.1475, 26.1508, 26.1473, 26.1498, 26.1503)
- Rules across a relation's messages may walk a run: `must any(g in h.groups:
  g.id == r.group)`, and `rel_<name>_bytes` asks a relation over the two
  messages' own bytes. (26.1511, 26.1515, 26.1518)
- A builder and an unseal for a region whose nonce or key is a `parameter`.
  (26.1512)
- Rust's views are `Copy`.
- C++ reserves more suffixes (`_word`, `_copy`, `_join`, `_decoded_len`), so
  a member whose name met one gains a trailing `_`.
- `--target picolisp`, a fifth language: readers, `validate` and builders
  for much of it, everything else declined by name. (26.1505)

## Since 1.01

### A field reads as a different value

- A run of structs inside a `sealed` or `coded` region, counted by a member
  of the region: C read its count as 0, so the run was always empty.
  (26.1467)
- A `[remaining]` run followed by a member placed by `at`, or by a `peek`
  at the frame's end, left that member's bytes off its end: `u8
  r[remaining]; u8 g at 0;` read one byte short, and the last byte of the
  frame belonged to no member. The run reaches the end now. (26.1456)

- C and C++ counted an element cut short by the end of the frame where
  Rust and Python did not, when its nested struct's own size depended on
  bytes not there: hull's `manifest` over nine bytes held one `entry` in C.
  They measure it as Rust and Python do now. (26.1449)
- The Wireshark dissector no longer tracks a conversation keyed on a field
  of a struct that follows a run: it read the key from the frame's first
  bytes and paired replies with the wrong requests. (26.1438)
- The Wireshark dissector reads a field of a struct that follows a run from
  where that struct starts: zip's central directory was placed by bytes 16 to
  19 of the archive rather than the end record's `cd_offset`. A run sized
  by such a field, and a `switch` on one, are dissected rather than left
  out. (26.1436, 26.1437)
- The Wireshark dissector reads pcapng's blocks: a size dividing a sum, or
  calling `max`, was not spelled, so every block's body and trailer went
  undissected and its length rule was not checked. A field a `when` reads
  behind a variable member is read where it stands. (26.1435)
- C and C++ measured a struct whose length passes 2^32 as a few bytes, and
  called it present: the extent's sum wrapped. (26.1445)
- The Wireshark dissector of a run whose count is past 2^61 showed what
  follows it at a negative offset: the length overflowed Lua's integers.
  (26.1442)
- The Wireshark dissector sizes a run by an expression over `remaining`:
  gzip's `deflated[max(remaining, 8) - 8]` ran to the frame's end and its
  `crc32` and `isize` were not shown. (26.1434)
- The Wireshark dissector reads a signed field of five to eight bytes, so a
  `switch` on an `i64` and what follows it are dissected rather than left
  out. (26.1429)
- The Wireshark dissector reads a length in packed decimal as the number its
  digits state, as every other reader does since 26.1396. `bcd2 n; u8 d[n]`
  gave `d` the byte's value. (26.1428)
- A `let` comparison with an operand that may be negative orders signed:
  `i32 x; let u8 neg = x < 0;` is 1 for x = -1, where every reader said 0.
  One that may be negative against one that may reach 2^63 is refused. Both
  walkers read a `let` that compares, which they left out. (26.1431)
- A `let`'s `/`, `%` and `>>` over a value that may be negative are signed:
  `i8 z; let i16 q = z / 3;` is -2 for z = -7, where every reader said
  21843; `/` and `%` truncate as C's do and `>>` keeps the sign. (26.1433)
- A `let` that another expression names is read there as its getter reads it,
  held to its declared width: `let u8 n = a * b; u8 p[n];` sized `p` by the
  whole product. Only a value that can leave its width is affected, and no
  schema in situ, fuzznet, openmlx4 or hull has one. (26.1426)
- A run an arm ends in, `u8 p[remaining]`, stops where a variant that states its
  size does, `variant v[n]`. It went on through the members behind the variant,
  in every language and both walkers. An arm that is a struct was right.
  (26.1425)

### A command says what it left out

- `gen-svd` dropped a register's `no_rmw`, a bus access narrower than the
  register, and reserved bits held at a policy without a word, so the
  register imported back had lost them silently. Each is a warning on
  stderr now, as the field side effects SVD cannot say already were.
  (26.1462)

### A schema that did not build

- Rust: an enum member or struct named `self` became `Self`, which no Rust
  identifier may be; it is `Self0`. (26.1443)
- Rust: a checksum's `[self_as]` wider than a byte was a `u8` constant that
  did not fit, so openmlx4's `fs2` did not compile; it is the low byte, as
  every reader uses. (26.1444)
- C++ and Rust: a member named like an accessor its class already has --
  `u8 x_count` beside `inner x[x_count]`, or a member called `validate` or
  `extent` -- gave two methods of one name and did not compile. That
  member's accessors take a trailing `_` now, `x_count_()` and
  `set_x_count_()`, in the language that has the name; the class's own keep
  theirs, and a schema that compiled is generated as before. fuzznet's
  `persist_wire` and `provision_record` and hull's `disc` build. (26.1448)
- Python: such a member was refused, "are one name in `class s`"; it takes
  the trailing `_` too, `view.x_count_` and `view.at_`, so those schemas
  build in all four languages. Still refused where the member shares its
  name with a type or an enum value. Rust: a member `x_raw` or `x_len_from`
  beside a terminated run `x`, and a member `resolve_offsets` under
  `--materialize`, still gave two methods of one name; they are renamed
  too. (26.1451)
- C++ and Python: a register field named `raw` met the word's own `raw`; it
  did not compile in C++ and raised on import in Python. It is `raw_` now,
  as in Rust, and the word keeps `raw`. Python: a field named `unchanged`,
  or `clear_x` beside a write-one-to-clear `x`, replaced the word's method
  of that name; it takes the `_` too. Where the field shares its name with
  an enum value, the module raised on import; it is refused, as such a
  member elsewhere already was. (26.1461)
- C++: the vector suite, and the conversation, driver, relation and
  reassembly layers, called a member named like a keyword (`type`) or
  renamed by 26.1448 under the wrong name; the vector suite read a member
  `validate` as the class's own check and reported it wrong. Rust: a member
  named `new` met the view's constructor. (26.1450)

### A message that stopped the program

- The Wireshark dissector of a schema with an `opaque` member failed with a
  Lua error on the first packet, openmlx4's `fs2` and `mfa` among them.
  (26.1441)
- The Python walker failed on a checksum whose `[self_as]` is wider than a
  byte, such as openmlx4's `0xFFFF`; each of its bytes reads as the low byte,
  as every other reader has it. (26.1440)
- `situc pack` failed on a schema with a delimited `decimal u64`, such as
  fuzznet's `node/permit.situ`, so no walker or situ-edit could open it.
  (26.1439)
- The Wireshark dissector of a `let` over fields behind a run or beside a
  varint failed with a Lua error on the first packet: it called arithmetic it
  had not defined, and showed a value it had declared no field for. (26.1427)

### A message is refused that was accepted

- A nested struct or variant arm of varying size placed after a run the
  frame cuts short: its accessor handed back a struct of no bytes, where
  the struct needs at least its minimum. Rust already refused the arm.
  (26.1466)
- A struct arm of a variant that states its size, where that size is less
  than the arm's struct can be -- mqtt's SUBSCRIBE in a one-byte body: C,
  C++ and Python handed out the window, Rust refused it. (26.1466)
- A member of a `sealed` region marked `[allow_unverified_read]` whose
  `[must_eq]`, `[max]`, closed enum, sized run's bound, encoding or
  terminator it breaks: `validate` asked none of them in C++, Rust and
  Python, and only the encoding and terminator in C. Both walkers now decline
  `validate` for such a struct rather than answer OK. (26.1465)
- A sealed region whose member breaks its `[must_eq]`, `[max]`, closed
  enum, sized run's bound, encoding or terminator: the region's open now
  refuses it once the tag has verified, in all four languages, where it
  handed the interior out. `validate` still reads nothing behind the gate,
  and both walkers decline such a gate's verdict. (26.1465)

### A builder writes a different message

- A member read past leading whitespace (`skip`) refuses a value that begins
  with whitespace, which its reader would have passed over, in all four
  languages. (26.1430)
- `[size = N]` runs are filled with zeros to their N bytes; what followed them
  was written inside. (26.1424)
- A varint or a bit field that counts structs holds their number, not the run's
  length in bytes, as bitcoin's `transaction` needs. C's did not compile.
  (26.1424)
- Python's builders raise `ConstraintError`, not `OverflowError`, for a number
  wider than its field. (26.1424)

### A schema is refused that was accepted

- A member whose struct ends in a `[remaining]` run, with bytes declared
  after it in the same frame -- `rest r; u8 x;`, or `rest r[3];` -- is
  refused: the run takes the rest of the frame, and every reader refused
  every message of it. Written in place, `u8 r[remaining]; u8 x;`, the run
  still leaves `x` its byte. (26.1455)
- A field whose own bounds leave it no value -- `u8 a [must_eq = 300]`,
  `[min = 5, max = 3]`, `[must_eq = a + 300]` -- is refused, and so is a variant whose
  discriminant can hold none of its cases where the default is `error`,
  or a closed enum's field whose bounds admit none of its members:
  `validate` refused every message of each. (26.1457)

### Accessors that came or went

- The setter of a member read past leading whitespace (`skip`, a `peek`
  included) does not write a value whose first byte its reader skips: C and
  C++ write nothing, Python raises `ConstraintError` and Rust panics. Every
  signature is what it was. (26.1432)
- Gone: C's view of a struct inside a sealed region, and of a run of
  them, `<region>_<member>_view`, `_at` and `_count`: each took the plain
  view and so reached the sealed plaintext without the token, and the
  run's count was a constant zero. C++ and Rust never had them; a scalar
  of such a struct at a fixed offset stays on the gate. A run counted by
  an expression there, `t1 x[c + 1]`, stopped situc in every language's
  `--layer drive`. C's gated getters for the members of such a struct of no
  fixed size went too: they called functions nothing defined. (26.1452)
- C, C++ and Rust: a member of a sealed region after a struct of no fixed
  size in it did not compile; it has no accessor in any language now, as
  Python already declined it, and one after a fixed-size struct is placed as
  before. (26.1454)
- The generated checks no longer break a reserved bit inside a sealed
  region and expect `validate` to refuse it, which it does not read; they
  failed over correct code in all four languages. (26.1452)
- The generated checks of a struct with no maximum build their baseline
  big enough for the arm a zero discriminant selects, and decline where
  zero means `error` and the case written instead does not fit; their
  baseline was refused before anything was broken. (26.1453)
- More such baselines are measured rather than left at the minimum: a
  message ending in a `[remaining]` run, fields narrower than a byte, a
  run `t x[n + 1]` of a struct with no fixed size, and the first case
  written where zero means `error`. A check is declined where zeros select
  an arm that takes the rest of the frame before a member. (26.1458)
- A check's baseline no longer writes a nested struct's digits where its
  member's offset counts from a struct whose start is not known, and is
  declined where zeros hold a nested variant whose zero is `error`, or a
  run with an element zeros cannot spell at any depth. (26.1460)
- C's `--layer build` declared `situ_count` and left it unused where a
  count field is solved from its run's length, `u8 n; t x[n + 1];`, which
  `-Werror` refused. (26.1459)

## Since 1.0

### A field reads as a different value

- **`f32` and `f64` are their IEEE 754 value in every language.** C and C++
  converted the bits as a number, so 1.5 read as 4.6e18 and was written as 1;
  Rust and Python returned the bits as an integer. The accessor's type is now
  `f32`/`f64` in Rust and `float` in Python: **an API change** for code that
  converted them itself. `f16` stays its bits. (26.1349, 26.1350)
- `build --owned` and the `edit` copy hold those values too, where they held
  1 for 1.5. (26.1387, 26.1388)
- `i24`, `i40`, `i48` and `i56` are negative where they should be in C++, and
  in C under a byte-order marker. (26.1378)
- A `u24` in a run away from offset zero is read from its own place in C, and
  a run of packed decimal is. (26.1378, 26.1379)
- A run sized by a packed decimal has the number its digits state, in C++,
  Rust and Python; they took the byte, `0x12` as 18. (26.1396)
- `switch` on a signed field wider than 32 bits chooses a negative `case` in C
  and C++. (26.1404)
- A member placed by `at`, inside a run's element in Rust, is read from the
  message and not from the element. (26.1362, 26.1365)
- A checksum over a region that ends in tagged items (`tlv`) runs to the end of
  the frame in C, where it left them out. (26.1419)
- Both walkers sum a covered region to its ends: one beginning or ending with
  reserved bytes, a pad, a marker, a variant or a half byte was summed short.
  Pack the image again. (26.1419)
- C's `_covered`, `_compute` and `_check` for a checksum inside a variant's arm
  are over the arm's bytes, where they were over none. (26.1418)
- `--materialize`'s offsets no longer count a member placed by `at`. (26.1416)
- A sealed region of a nested struct opens on the nested struct's own bytes.
  (26.1392)

### A message that stopped the program

- Rust's `validate` panicked on a run of structs, or two in a row, whose length
  is digits up to a delimiter behind another member, where the message ends
  ahead of the digits. Regenerate. (26.1423)

### A message is refused that was accepted

- A count, a length or an index entry reaching past the frame or past its
  `[size = N]`. (26.1376, 26.1380, 26.1382)
- One that ends inside a member's `[size = N]` bytes, behind a member of
  varying length. (26.1417)
- A nested struct ending in `[remaining]`, or read through a field of its own,
  of which the frame holds less than its minimum. C and C++ read past the
  message in some of these. (26.1374, 26.1395)
- A member placed by `at` outside its `[max]`, where it is a wide integer, a
  packed decimal or under a byte-order marker. (26.1385)
- `required` asks for all of a variant that states its size, and for more
  than 2 GiB where the message says so. (26.1346, 26.1355)

### A schema is refused that was accepted

- One with a member behind a variant's `default: opaque`, which takes all that
  is left; the walkers read that member from the arm's own bytes. Give the
  variant a size, `variant v[n] switch ...`. (26.1415)

### A message is accepted that was refused

- One whose discriminant no `case` names and which ends there, under
  `default: opaque`; its struct's `SIZE_MIN` is smaller. (26.1383)
- One with a nested struct placed behind a `[since]` member its version does
  not carry. (26.1399)

### Accessors that came or went

- Gone: Rust's setter for a member placed by `at`, which wrote another byte
  (26.1364); the setter of a `let` over a discriminant, or over a field
  another member is placed by (26.1335, 26.1336); C's
  for a nested length, where it wrote over another field (26.1393).
- Gone: builders for a variant whose size is its own discriminant,
  `variant v[n] switch (n)`, which wrote another arm's message. (26.1418)
- C's accessors take the struct arguments they read, and only those.
  (26.1337)
- The `edit` copy holds fixed arrays, so its C struct has more members, and
  names what it leaves out. (26.1388, 26.1390)

### New

- A run may end by a field of each element's header,
  `chunk c[] while (h.kind != 0)`, or by a number written in digits, as HTTP's
  chunks do. (26.1397, 26.1401)
- A member behind a nested header of no fixed size, `u8 body[h.size]`.
  (26.1393)
- `size(other_struct)` as a member's size. (26.1317)
- Builders for floats, signed integers of three to seven bytes, runs an
  argument measures, and numbers in digits with no width stated. (26.1389,
  26.1391, 26.1402)
- `import-ksy`, a Kaitai Struct description as a schema. (26.1320)
- The runtimes for C++, Rust and Python are installed with `situc`, under
  `$(situc --print-std-dir)/runtime`, and `situ.hpp` beside `situ.h`. (26.1411)

Besides these, schemas whose generated code did not compile in one language or
another now do (a field called `e`, `type` or `property` behind one of no fixed
size, and a member behind a run whose element takes the rest of the frame,
26.1413), the generated checks ask more in C++, Rust and Python, and
`situc build` takes about a third of the CPU it took. (26.1406)

Held by a test for every schema 1.0 came with (26.1409): each still builds,
its wire contract is unchanged, everything its generated code declared in the
four languages is declared alike, and every accessor gives the same answer
about 1.0's own test messages. The only difference is the `edit` copies' new
members.

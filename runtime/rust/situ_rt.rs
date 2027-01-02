//! The Rust runtime for generated situ accessors (section 26.18).
//!
//! Rust expresses the capability system more naturally than any other target
//! situ has, and most of that costs nothing here because the language already
//! does it:
//!
//!   * **Invalidation (section 12.3) is the borrow checker.** A view holds a
//!     slice of the caller's buffer. Writing through a `&mut` while a `&` view
//!     is outstanding does not compile, so the generation counter the C runtime
//!     carries is not needed -- the check happens before the program runs.
//!   * **An error cannot be dropped.** `Result` is `#[must_use]`.
//!   * **A sealed region's gate cannot be constructed.** Its field is private
//!     to the module that defines it, so no code outside can make one, and the
//!     only thing that does is the open that checks the tag.
//!
//! `no_std`, no allocation, no panics in generated code: every fallible path
//! returns `Result`. That is the same discipline the C backend keeps, for the
//! same targets.
//!
//! Codecs bind the C implementation (decision 0017), which is where the one
//! `unsafe` in a situ program lives. Generated code marks it at the call site
//! rather than burying it.

#![no_std]
#![allow(dead_code)]

/// What can go wrong. The same failure classes the C runtime names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
	/// A view would not fit the buffer, or an index is past the end.
	Bounds,
	/// A field holds a value the schema does not admit.
	Constraint,
	/// A version field names something this build does not parse.
	Version,
	/// A tag has not verified, or a covered write left one stale.
	Tag,
	/// A sealed interior was reached before its stage ran.
	Stage,
	/// Not an error in the way the others are: the bytes so far are a valid
	/// prefix and more are needed. A stream reader gets this on every
	/// partial read, which is why it is separate from `Bounds` -- that one
	/// means a read went outside the buffer, which is a bug or an attack.
	Truncated,
	/// A checksum does not match the bytes it covers. Distinct from `Tag`,
	/// which means a cryptographic gate refused: this says the message is
	/// corrupt or truncated.
	Checksum,
	/// A recursive type nested deeper than THIS BUILD will follow (0054).
	///
	/// Separate from `Constraint`: a message deeper than the format's own
	/// `[depth]` is malformed, one deeper than `[limit]` is well formed and
	/// refused anyway. A receiver logging them alike reports its own
	/// configuration as an attack.
	Depth,
}

impl Error {
	/// The C runtime's code as an `Error`. One place, because a tier-1
	/// codec's ABI reports failure the way every other C boundary here does
	/// -- an `situ_err_t` -- and a caller crossing it needs the same names
	/// the rest of this module uses (13.2a).
	///
	/// Anything unrecognised is `Constraint`: an implementation reporting a
	/// code this build does not name has still refused the input, and the
	/// one thing that must not happen is reading its output anyway.
	pub fn from_code(code: u32) -> Error {
		match code {
			1 => Error::Bounds,
			3 => Error::Version,
			4 => Error::Tag,
			5 => Error::Stage,
			7 => Error::Truncated,
			8 => Error::Checksum,
			9 => Error::Depth,
			_ => Error::Constraint,
		}
	}
}

pub type Result<T> = core::result::Result<T, Error>;

/// What a builder hands the caller's seal (26.1192).
///
/// situ never sees a key or runs a cipher (14.6): the primitive and the key
/// are the caller's, in the closure. What situ states is which bytes are
/// which: `aad` is the tag's coverage before the region, `text` the
/// plaintext to encrypt where it lies, `tag` the slot to write, and
/// `key_id` the value of the field the region's `key =` names. `nonce` is
/// empty where the region names none. `key` is the key itself where the
/// schema names one the caller holds, `parameter u8 k[32]`, and empty
/// where it names none (26.1512). A seal returning `false` refuses the
/// build with `Error::Tag`, and the region is zeroed.
pub struct Sealing<'a> {
	pub key_id: Option<u64>,
	pub nonce: &'a [u8],
	pub aad: &'a [u8],
	pub text: &'a mut [u8],
	pub tag: &'a mut [u8],
	pub key: &'a [u8],
}

/// The answer to "is a whole message here yet, and if not how many bytes?"
///
/// Its own type rather than `Result<usize>`, because both arms carry a number
/// and they mean different things: one is the message's length, the other is
/// a lower bound on it. A `Result` would have to drop one of them or smuggle
/// it through the error, and a caller framing a stream needs both -- the
/// first to consume, the second to size the next read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
	/// A whole message is present, and this is how long it is. Anything
	/// beyond it belongs to the next one.
	Complete(usize),
	/// Not yet. At least this many bytes are needed in total -- not this
	/// many more.
	Need(usize),
	/// Never: the bytes so far already break the format -- a recursive
	/// struct nested past its `[depth]` (`Constraint`) or past this build's
	/// `[limit]` (`Depth`) -- and no further byte can mend that (26.1174).
	Refused(Error),
}

/// Where a walk over a run stands, for a run's `_next` (0060).
///
/// A run whose elements have no single size is Sequential: the indexed
/// accessor reaches element `index` by reading every one before it, so a
/// loop over it is quadratic. `_next` resumes from here instead. Start from
/// `Cursor::default()`, and keep it with the view it walks: it holds an
/// offset, not a borrow.
///
/// `at` is where the element `_next` last handed out begins, and `n` how
/// many it has handed out; the next call reads that element again to ask
/// whether it ended the run, so the walk is the run's own. `total` is a
/// counted run's count, read on the first call and kept, since a count
/// behind another run is found by walking that run (26.1224).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cursor {
	pub at: usize,
	pub n: usize,
	pub total: usize,
}

/// The obligations outstanding over a buffer: tags that no longer match the
/// bytes (section 14.2), and fields that no longer equal what they derive
/// from (section 16.1). One word for both, because a message is either ready
/// to send or it is not.
///
/// The other three backends hang this off a `message` that also owns the
/// buffer. Here it is a separate value the caller holds and passes, because a
/// message owning the bytes is the one thing this backend cannot have: a view
/// *borrows* the caller's slice, and that borrow is how section 12.3's
/// invalidation rule is enforced at compile time. Putting the buffer behind
/// another object would mean handing out the borrow from inside it, and then
/// the dirty word and the bytes would be borrowed together -- so marking a
/// bit would conflict with holding the view that wrote it.
///
/// Passing it separately also makes the cost visible in the signature, which
/// is what the message parameter buys in C.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dirty(u32);

impl Dirty {
	#[inline]
	pub const fn new() -> Self {
		Self(0)
	}

	/// A covered write happened; what it invalidates is now stale.
	#[inline]
	pub fn mark(&mut self, bits: u32) {
		self.0 |= bits;
	}

	#[inline]
	pub fn clear(&mut self, bits: u32) {
		self.0 &= !bits;
	}

	#[inline]
	pub fn is_stale(&self, bits: u32) -> bool {
		self.0 & bits != 0
	}

	#[inline]
	pub const fn bits(&self) -> u32 {
		self.0
	}

	/// `Err(Error::Tag)` unless every obligation has been discharged.
	#[inline]
	pub fn transmittable(&self) -> Result<()> {
		if self.0 == 0 {
			Ok(())
		} else {
			Err(Error::Tag)
		}
	}
}

#[inline]
/// Advance an offset by a length the message chose, and stop at the end.
///
/// How many bytes remain in `limit` beyond `at`, saturating at zero.
///
/// The counterpart to `advance`, and what a walk's "does this element fit"
/// question wants: `at + size > limit` wraps where `size` comes from a `u32`
/// length field -- `extent` for a struct with a `u32 len` is `4 + len`, which
/// can approach the whole range -- and a wrapped sum is SMALLER than the
/// truth, which is the direction that turns an overlong element into one that
/// fits. `size > remaining(limit, at)` asks the same question and cannot
/// wrap (26.676).
pub fn remaining(limit: usize, at: usize) -> usize {
	limit.saturating_sub(at)
}

/// `sum(lens)` (26.896): `situ_sum_run`, saturating at 32 bits with it.
#[must_use]
pub fn sum_run(data: &[u8], count: usize, width: usize, big: bool) -> usize {
	let mut total: u64 = 0;
	for element in data.chunks_exact(width).take(count) {
		let mut value: u64 = 0;
		for at in 0..width {
			let from = if big { at } else { width - 1 - at };
			value = (value << 8) | u64::from(element[from]);
		}
		total = total.saturating_add(value).min(0xFFFF_FFFF);
	}
	total as usize
}

/// One element of a run, read by index in what sizes or places a member
/// (26.1895): `situ_element_u64`. `data` is from the run's start to the
/// frame's end, `at` the element's stride and where in it the value starts.
#[must_use]
pub fn element(data: &[u8], index: i64, count: usize, at: (usize, usize),
               width: usize, big: bool) -> u64 {
	let (stride, first) = at;
	let index = match usize::try_from(index) {
		Ok(index) if index < count && index < data.len() / stride => index,
		_ => return 0,
	};
	let start = index * stride + first;
	let mut value: u64 = 0;
	for byte in 0..width {
		let from = if big { byte } else { width - 1 - byte };
		value = (value << 8) | u64::from(data[start + from]);
	}
	value
}

/// A member placed after a variable-length region has an offset that is a sum
/// of lengths an attacker fills in: `example/packet` with `hdr.length =
/// 0xffff` puts its tag 65581 bytes into a 62-byte message. Rust's answer to
/// the slice that follows is a panic, which in a `no_std` build is an abort --
/// a denial of service rather than a mitigation (26.27).
///
/// Saturating rather than wrapping, though `usize` here is wider than the
/// `u32` the C runtime uses: the two agree about where a member is, and
/// agreeing is the property four backends over one layout exist to keep.
pub fn advance(at: usize, by: usize, limit: usize) -> usize {
	let room = limit.saturating_sub(at);

	at + if by < room { by } else { room }
}

/// `pad_to(n)` (decision 0043): the next multiple of n, clamped to the view
/// the way `advance` is, so an aligned offset past a short message is a
/// `validate` failure rather than a panic on the slice that follows.
pub fn align_up(at: usize, n: usize, limit: usize) -> usize {
	advance(at, pad_to(at, n), limit)
}

/// A running framing total, saturating at **`u32`** rather than at
/// `usize`.
///
/// `required` reports a byte count to a caller, and the other three
/// backends carry it in a `uint32_t` and saturate there -- deliberately,
/// which is 26.651: a `u32` length of `0xFFFFFFFF` once answered
/// `0x80000004`, two gigabytes a caller can actually satisfy and then be
/// handed a body truncated from the four declared. Saturating at the
/// type's maximum makes the answer a recognisable refusal instead.
///
/// This backend carries the total in a `usize` and `saturating_add`
/// saturates there, so for a hostile length it answered 8589934594 where
/// the other three answered 4294967295 -- and on a 32-bit target it would
/// have agreed with them, which makes the divergence depend on the
/// pointer width. Four backends that disagreed would mean a schema means
/// four things, so the ceiling is `u32::MAX` here too (26.732).
pub fn need(at: usize, by: usize) -> usize {
	at.saturating_add(by).min(u32::MAX as usize)
}

/// The same question asked of a product: a counted run reports a minimum
/// for every element the count still promises, which is a declared count
/// times a constant and so is exactly the multiplication a hostile count
/// overflows.
pub fn need_mul(count: usize, each: usize) -> usize {
	count.saturating_mul(each).min(u32::MAX as usize)
}

/// `pad_to(n)`'s padding on its own, UNCLAMPED: how many bytes from `at`
/// to the next multiple of `n`.
///
/// `align_up` above clamps its result to the view, because an accessor
/// asks which bytes are in the frame. `required` asks how many a whole one
/// needs and must never clamp -- a pad term capped at what has arrived
/// dragged the total down to exactly that and reported a message with a
/// trailing pad COMPLETE three bytes short (26.730). Split out rather than
/// inlined at the two call sites so the clamped and unclamped forms cannot
/// drift, which is how C's runtime has always had it.
pub fn pad_to(at: usize, n: usize) -> usize {
	(n - at % n) % n
}

/// Zero where the bytes are not all there, which is what the C runtime's
/// accessors answer and what `advance` above exists to make necessary.
///
/// Indexing was the alternative and it is a *panic*: in a `no_std` build an
/// abort, over bytes the caller did not choose. Every generated accessor is
/// supposed to have asked first, and the ones that had not were found one at a
/// time by four backends disagreeing -- three of them returning zero while
/// this one died. The floor belongs here rather than in each caller (26.51).
#[inline]
fn holds(len: usize, at: usize, width: usize) -> bool {
	width <= len && at <= len - width
}

/// A big-endian read of `width` bytes at `at`.
pub fn read_be(bytes: &[u8], at: usize, width: usize) -> u64 {
	if !holds(bytes.len(), at, width) {
		return 0;
	}
	let mut value: u64 = 0;
	let mut i = 0;
	while i < width {
		value = (value << 8) | bytes[at + i] as u64;
		i += 1;
	}
	value
}

/// The same, little end first.
#[inline]
pub fn read_le(bytes: &[u8], at: usize, width: usize) -> u64 {
	if !holds(bytes.len(), at, width) {
		return 0;
	}
	let mut value: u64 = 0;
	let mut i = width;
	while i > 0 {
		i -= 1;
		value = (value << 8) | bytes[at + i] as u64;
	}
	value
}

#[inline]
pub fn write_be(bytes: &mut [u8], at: usize, width: usize, value: u64) {
	// Nothing where the bytes are not all there. A setter that panicked over
	// an offset the message chose is the same denial of service the reads
	// were, and the other three do nothing here.
	if !holds(bytes.len(), at, width) {
		return;
	}
	let mut i = 0;
	while i < width {
		bytes[at + i] = (value >> (8 * (width - 1 - i))) as u8;
		i += 1;
	}
}

#[inline]
pub fn write_le(bytes: &mut [u8], at: usize, width: usize, value: u64) {
	if !holds(bytes.len(), at, width) {
		return;
	}
	let mut i = 0;
	while i < width {
		bytes[at + i] = (value >> (8 * i)) as u8;
		i += 1;
	}
}

/// Host order, for `endian native` (8.3).
///
/// `cfg!` rather than a constant situc writes into the output: situc runs on
/// the machine building the code and not on the machine running it, so the
/// order has to be decided by the compiler that has the target in front of it
/// (invariant 8). Both arms compile on both, and the dead one folds away.
///
/// This backend had neither, and read every `native` field big-endian --
/// silently, on every little-endian host. Nothing noticed because no schema in
/// the repository used host order until `example/netlink`.
#[inline]
pub fn read_ne(bytes: &[u8], at: usize, width: usize) -> u64 {
	if cfg!(target_endian = "big") {
		read_be(bytes, at, width)
	} else {
		read_le(bytes, at, width)
	}
}

#[inline]
pub fn write_ne(bytes: &mut [u8], at: usize, width: usize, value: u64) {
	if cfg!(target_endian = "big") {
		write_be(bytes, at, width, value)
	} else {
		write_le(bytes, at, width, value)
	}
}

/// A bit-packed field, read through the bytes it lives in.
///
/// `msb` selects the bit numbering: most significant first is the wire
/// convention, least significant first is what registers usually want.
#[inline]
pub fn read_bits(bytes: &[u8], offset_bits: usize, width: usize, msb: bool) -> u64 {
	let first = offset_bits / 8;
	let last = (offset_bits + width - 1) / 8;
	let span = (last - first + 1) * 8;
	// Assembled in the direction the bit numbering runs: earlier bytes carry
	// the LESS significant bits where bit 0 is the least significant bit of
	// the first byte, which is what `situ_bits_get_lsb` says in C. Reading
	// them big-endian either way is right within one byte and wrong across
	// two: a four-bit field at bit 7 of `15 EF` read 11 here and 14 in C
	// (26.223, 26.375).
	let raw = if msb {
		read_be(bytes, first, last - first + 1)
	} else {
		read_le(bytes, first, last - first + 1)
	};

	let skip = offset_bits - first * 8;
	let shift = if msb { span - skip - width } else { skip };
	(raw >> shift) & ((1u64 << width) - 1)
}

#[inline]
pub fn write_bits(bytes: &mut [u8], offset_bits: usize, width: usize, msb: bool,
		value: u64) {
	let first = offset_bits / 8;
	let last = (offset_bits + width - 1) / 8;
	let span = (last - first + 1) * 8;
	let count = last - first + 1;
	// Both ends of the same rule: a writer assembling one way and a reader
	// the other round-trips and is still wrong on the wire.
	let raw = if msb { read_be(bytes, first, count) }
	          else { read_le(bytes, first, count) };

	let skip = offset_bits - first * 8;
	let shift = if msb { span - skip - width } else { skip };
	let mask = ((1u64 << width) - 1) << shift;

	let held = (raw & !mask) | ((value & ((1u64 << width) - 1)) << shift);
	if msb {
		write_be(bytes, first, count, held);
	} else {
		write_le(bytes, first, count, held);
	}
}

/// Sign-extend a `width`-bit value held in the low bits of `raw`.
#[inline]
pub fn sign_extend(raw: u64, width: usize) -> i64 {
	if width >= 64 {
		return raw as i64;
	}
	let sign = 1u64 << (width - 1);
	((raw ^ sign).wrapping_sub(sign)) as i64
}

/// Content length of a nul-terminated field, bounded by its capacity.
#[inline]
pub fn nul_len(bytes: &[u8]) -> usize {
	let mut i = 0;
	while i < bytes.len() {
		if bytes[i] == 0 {
			return i;
		}
		i += 1;
	}
	bytes.len()
}

/// A byte position no byte occupies, for a format with no quote or escape.
pub const NO_BYTE: u32 = 0x100;

/// Where a delimited member's content stops (section 8.6.1).
///
/// The offset of the first occurrence of `delim` within `bytes`, or
/// `bytes.len()` where it is not there. The caller distinguishes the two: a
/// member whose delimiter is absent is truncated rather than empty, and a
/// getter is not the place to decide what to do about that.
#[inline]
pub fn scan(bytes: &[u8], delim: &[u8]) -> usize {
	let limit = bytes.len();

	if delim.is_empty() || delim.len() > limit {
		return limit;
	}
	let mut i = 0;
	while i + delim.len() <= limit {
		if &bytes[i..i + delim.len()] == delim {
			return i;
		}
		i += 1;
	}
	limit
}

/// Where the first of ANY of `delims` is, and how long it was.
///
/// A scalar in a text format usually ends at whichever of a set comes first
/// -- a JSON number at `,`, `]`, `}` or a space. `until "," | "]" | "}"` is
/// that, and this is the scan it compiles to.
///
/// Returns `(offset, took)`, with `took` the length of the alternative that
/// matched and 0 where none did: a delimited member's span includes its
/// delimiter, so which one matched decides where the next member starts.
///
/// Earliest offset wins, and the longest match at that offset -- `\r` and
/// `\r\n` can match in the same place, and taking the shorter would leave
/// the newline as the next member's first byte.
#[inline]
pub fn scan_any(bytes: &[u8], delims: &[&[u8]]) -> (usize, usize) {
	let limit = bytes.len();

	for i in 0..limit {
		let mut best = 0usize;
		let byte = bytes[i];
		for one in delims {
			let n = one.len();
			if n == 0 || one[0] != byte || n <= best || i + n > limit {
				continue;
			}
			if &bytes[i..i + n] == *one {
				best = n;
			}
		}
		if best != 0 {
			return (i, best);
		}
	}
	(limit, 0)
}

/// `scan_any` where every alternative is one byte: the first byte in `set`,
/// and `took` one where there is one -- the answer `scan_any` gives for such
/// a list, without comparing a slice per alternative (26.1230).
#[inline]
pub fn scan_bytes(bytes: &[u8], set: &[u8]) -> (usize, usize) {
	match bytes.iter().position(|byte| set.contains(byte)) {
		Some(at) => (at, 1),
		None => (bytes.len(), 0),
	}
}

/// Several delimiters AND an escaping form: `scan_any` with `scan_relaxed`'s
/// quote and escape state (26.955). One quote flag over the whole scan, so
/// each alternative is tried only outside a quoted run and never at a byte
/// an escape made content; earliest first, longest second. Byte for byte
/// the loop of `situ_scan_any_relaxed` in the C runtime.
#[inline]
pub fn scan_any_relaxed(bytes: &[u8], delims: &[&[u8]], quote: u32, escape: u32)
		-> (usize, usize) {
	let limit = bytes.len();
	let mut quoted = false;
	let mut i = 0;

	while i < limit {
		if escape != NO_BYTE && bytes[i] as u32 == escape {
			i += 2;		// the next byte is content, whatever it is
			continue;
		}
		if quote != NO_BYTE && bytes[i] as u32 == quote {
			quoted = !quoted;
			i += 1;
			continue;
		}
		if !quoted {
			let mut best = 0usize;
			for one in delims {
				let n = one.len();
				if n == 0 || n <= best || i + n > limit {
					continue;
				}
				if &bytes[i..i + n] == *one {
					best = n;
				}
			}
			if best != 0 {
				return (i, best);
			}
		}
		i += 1;
	}
	(limit, 0)
}

/// How many leading bytes are in a set: the lead a `skip` member owns.
///
/// The inverse question to `scan`, and it needs its own function rather than
/// a delimiter list because it is a membership test repeated -- while the
/// next byte is one of these -- where a scan matches a sequence.
///
/// A lead that runs to the end of the buffer returns the length rather than
/// failing: whitespace to the end of a message is a message with no member
/// after it, which the member's own bounds check reports.
#[inline]
pub fn skip_run(bytes: &[u8], lead: &[u8]) -> usize {
	for (i, byte) in bytes.iter().enumerate() {
		if !lead.contains(byte) {
			return i;
		}
	}
	bytes.len()
}

/// The same, with a byte that makes the delimiter inert.
///
/// `quote` toggles: inside a quoted run the delimiter is content. `escape`
/// applies to the byte after it, including a quote byte and including itself.
/// Either may be `NO_BYTE`.
///
/// A quoted run left open finds no delimiter, which is the same answer as one
/// that is not there -- and the right one, since the content the schema
/// describes has not been terminated.
#[inline]
pub fn scan_relaxed(bytes: &[u8], delim: &[u8], quote: u32, escape: u32) -> usize {
	let limit = bytes.len();

	if delim.is_empty() || delim.len() > limit {
		return limit;
	}

	let mut quoted = false;
	let mut i = 0;
	while i + delim.len() <= limit {
		if escape != NO_BYTE && bytes[i] as u32 == escape {
			i += 2;		// the next byte is content, whatever it is
			continue;
		}
		if quote != NO_BYTE && bytes[i] as u32 == quote {
			quoted = !quoted;
			i += 1;
			continue;
		}
		if !quoted && &bytes[i..i + delim.len()] == delim {
			return i;
		}
		i += 1;
	}
	limit
}

/// A number written as digits, or `None` where it is not one (section 8.6.2).
///
/// `Option` rather than `Result`: there is one way to fail and naming it
/// would be a second error type for the same fact. Refused for the reasons a
/// protocol cares about -- an empty run, because no digits is not the number
/// zero; a byte that is not a digit in this base, including a trailing space;
/// and a value above `max`, which is the declared type's range.
///
/// Overflow is checked before it happens. Detecting it afterwards by looking
/// for a result that got smaller is a wrap, which panics in a debug build and
/// is merely wrong in a release one.
#[inline]
pub fn parse_uint(bytes: &[u8], radix: u32, max: u64) -> Option<u64> {
	if bytes.is_empty() || !(2..=16).contains(&radix) {
		return None;
	}

	let mut value: u64 = 0;
	for &byte in bytes {
		let digit = match byte {
			b'0'..=b'9' => (byte - b'0') as u32,
			b'a'..=b'f' => (byte - b'a') as u32 + 10,
			b'A'..=b'F' => (byte - b'A') as u32 + 10,
			_ => return None,
		};
		if digit >= radix {
			return None;
		}
		// The digit against `max` first: below sixteen the subtraction
		// wrapped, and `9` read into a `decimal u3` (26.1072).
		if digit as u64 > max || value > (max - digit as u64) / radix as u64 {
			return None;
		}
		value = value * radix as u64 + digit as u64;
	}
	Some(value)
}

/// Byte `i` of a `number`, counted from its high one: radix 257 says the low
/// one comes first.
fn from_the_top(bytes: &[u8], radix: u32, i: usize) -> u8 {
	bytes[if radix == 257 { bytes.len() - 1 - i } else { i }]
}

/// `number u32 n[size]` (26.1983): one integer in as many bytes as there are,
/// `None` where it is past `max`. No bytes are 0.
pub fn parse_bytes(bytes: &[u8], radix: u32, max: u64) -> Option<u64> {
	let mut value: u64 = 0;
	for i in 0..bytes.len() {
		if value >> 56 != 0 {
			return None;
		}
		value = (value << 8) | from_the_top(bytes, radix, i) as u64;
	}
	if value <= max {
		Some(value)
	} else {
		None
	}
}

/// The same in two's complement, from `-max - 1`, as the value's 64 bits.
pub fn parse_signed_bytes(bytes: &[u8], radix: u32, max: u64) -> Option<u64> {
	let negative = !bytes.is_empty() && from_the_top(bytes, radix, 0) >= 0x80;
	let mut value: u64 = if negative { u64::MAX } else { 0 };
	for i in 0..bytes.len() {
		// The shift would lose the sign.
		if value >> 55 != 0 && value >> 55 != 0x1FF {
			return None;
		}
		value = (value << 8) | from_the_top(bytes, radix, i) as u64;
	}
	let held = if value >> 63 != 0 { !value } else { value };
	if held <= max {
		Some(value)
	} else {
		None
	}
}

/// `[minimal]`: no byte the value does not need, so 0 is no bytes.
pub fn bytes_minimal(bytes: &[u8], radix: u32) -> bool {
	bytes.is_empty() || from_the_top(bytes, radix, 0) != 0
}

/// And of a signed one a byte: DER's INTEGER is this.
pub fn signed_bytes_minimal(bytes: &[u8], radix: u32) -> bool {
	if bytes.len() < 2 {
		return bytes.len() == 1;
	}
	let top = ((from_the_top(bytes, radix, 0) as u32) << 8)
		| from_the_top(bytes, radix, 1) as u32;
	(0x80..0xFF80).contains(&top)
}

/// `parse_uint` over the digits a `[padded]` field holds (26.948).
///
/// The digits stop at the first NUL or space, and every byte from there to
/// the end of the width must be a NUL or a space -- ustar's `0000644` and a
/// NUL. A field with no terminator is all digits, and one that is all padding
/// is zero, as GNU tar writes an unused `devmajor` and every tar reader takes
/// it. The same signature as
/// `parse_uint`, so a generated call site changes its name and nothing else;
/// a malformed padding hands it no digits, which it refuses.
#[inline]
pub fn parse_uint_padded(bytes: &[u8], radix: u32, max: u64) -> Option<u64> {
	let stop = bytes.iter().position(|&b| b == 0 || b == b' ').unwrap_or(bytes.len());
	if bytes[stop..].iter().any(|&b| b != 0 && b != b' ') {
		return None;
	}
	if stop == 0 {
		return Some(0);
	}
	parse_uint(&bytes[..stop], radix, max)
}

/// A signed text number: an optional leading `-`, then digits.
///
/// A separate function rather than a flag on `parse_uint`, so every schema
/// written before signed text numbers existed calls exactly what it called
/// before.
///
/// `-` and never `+`, and no `-0`. Both are the rule `[minimal]` already
/// states about leading zeros: `+5` and `5` are two spellings of one value,
/// and so are `-0` and `0`. Refusing them keeps a signed text number
/// canonical, which the unsigned form is.
pub fn parse_int(bytes: &[u8], radix: u32, low: i64, high: i64) -> Option<i64> {
	if bytes.is_empty() {
		return None;
	}

	let negative = bytes[0] == b'-';
	let digits = if negative { &bytes[1..] } else { bytes };

	// The magnitude reaches one further down than up, and building the
	// ceiling from the bound avoids negating `i64::MIN`.
	let ceiling = if negative {
		(-(low + 1)) as u64 + 1
	} else {
		high as u64
	};

	let value = parse_uint(digits, radix, ceiling)?;
	if negative && value == 0 {
		return None;
	}

	Some(if negative { -(value as i64) } else { value as i64 })
}

/// Parse a decimal number that may carry a point and an exponent (0056).
///
/// EXACT, and never a float: reports a significand and a power of ten, so
/// that the value is `significand * 10^exponent`. `12.5e3` is `(125, 2)`;
/// `-0.004` is `(-4, -3)`; `1.50` is `(150, -2)`.
///
/// The pair reflects the bytes rather than the value, which is why `1.50`
/// and `1.5` differ here and are the same number. Normalising would make a
/// reading of the bytes into a rewriting of them.
///
/// `str::parse::<f64>()` is correctly rounded and is still not what this
/// does. The C runtime has no correctly-rounded parser it can reach --
/// `strtod` is locale-dependent and absent from a freestanding build -- and
/// a construct that meant one thing in three backends and another in the
/// fourth is what the four-way differential exists to prevent.
///
/// The grammar:
///
///     [ "-" ] digit+ [ "." digit+ ] [ ("e" | "E") [ "+" | "-" ] digit+ ]
///
/// `-0` is accepted, where `parse_int` refuses it: that refusal buys the
/// integer form canonicality, and `1.50` against `1.5` means this form
/// cannot have it whatever the sign does.
#[must_use]
pub fn parse_scaled(bytes: &[u8], low: i64, high: i64) -> Option<(i64, i32)> {
	if bytes.is_empty() {
		return None;
	}

	let negative = bytes[0] == b'-';
	let rest = if negative { &bytes[1..] } else { bytes };
	// Where `low` is zero or more a minus sign leaves room for zero alone --
	// `-0`, which the other three accept. The expression below overflowed
	// from such a `low`: a panic in a debug build, and in a release one
	// `-75` read as 65461 in a `u16` (26.1072).
	let ceiling = if !negative {
		high as u64
	} else if low >= 0 {
		0
	} else {
		(-(low + 1)) as u64 + 1
	};

	let mut magnitude: u64 = 0;
	let mut fraction: i64 = 0;
	let mut at = 0usize;

	// The integer part. At least one digit, so a leading point is refused
	// for the reason an empty run is: no digits is not the number zero.
	let start = at;
	while at < rest.len() && rest[at].is_ascii_digit() {
		let digit = u64::from(rest[at] - b'0');
		if digit > ceiling || magnitude > (ceiling - digit) / 10 {
			return None;
		}
		magnitude = magnitude * 10 + digit;
		at += 1;
	}
	if at == start {
		return None;
	}

	// The fraction moves the point rather than the value: each digit is one
	// more digit of the significand and one less power of ten.
	if at < rest.len() && rest[at] == b'.' {
		at += 1;
		let first = at;
		while at < rest.len() && rest[at].is_ascii_digit() {
			let digit = u64::from(rest[at] - b'0');
			if digit > ceiling || magnitude > (ceiling - digit) / 10 {
				return None;
			}
			magnitude = magnitude * 10 + digit;
			fraction += 1;
			at += 1;
		}
		if at == first {
			return None;
		}
	}

	// The exponent, with its own sign. `+` is allowed here where the
	// significand's is not: `1e+3` is what a great many formats write.
	let mut exponent: i64 = 0;
	if at < rest.len() && (rest[at] == b'e' || rest[at] == b'E') {
		at += 1;
		let mut down = false;
		if at < rest.len() && (rest[at] == b'+' || rest[at] == b'-') {
			down = rest[at] == b'-';
			at += 1;
		}
		let first = at;
		while at < rest.len() && rest[at].is_ascii_digit() {
			// Bounded well inside `i64` so the subtraction below cannot
			// overflow before the `i32` check refuses it.
			if exponent > 1_000_000_000 {
				return None;
			}
			exponent = exponent * 10 + i64::from(rest[at] - b'0');
			at += 1;
		}
		if at == first {
			return None;
		}
		if down {
			exponent = -exponent;
		}
	}

	if at != rest.len() {
		return None;	// a byte the grammar does not have
	}

	let scale = exponent - fraction;
	let scale = i32::try_from(scale).ok()?;
	let value = if negative {
		-(magnitude as i64)
	} else {
		magnitude as i64
	};
	Some((value, scale))
}

/// What `[trim]` removes where a schema states nothing: HTTP's OWS, space
/// and horizontal tab.
///
/// Not `u8::is_ascii_whitespace`, which also takes CR, LF and FF -- three of
/// which are framing in the protocols this default is for. A schema states
/// its own set with `whitespace`, and the generated code passes it.
pub const OWS: &[u8] = b" \t";

/// The value with the optional whitespace at either end removed.
///
/// The set is the caller's, because it is the schema's: it used to be a
/// constant here and in four other places, and the walker's own comment
/// said that a second copy of what `[trim]` removes is how two readers of
/// one attribute start disagreeing.
/// Erase bytes that held a secret (section 14.6).
///
/// Through `write_volatile`, so the writes are observable behaviour the
/// compiler may not discard as dead stores to storage about to die -- which
/// is the same reason `situ_zeroize` in the C runtime writes through a
/// volatile pointer, and this is deliberately its twin rather than a
/// `slice::fill(0)` that LLVM is free to remove.
///
/// `compiler_fence` after them, so the erase is not sunk past a later
/// operation that a reader would take as "the secret is gone by here".
#[inline]
pub fn zeroize(bytes: &mut [u8]) {
	for byte in bytes.iter_mut() {
		// SAFETY: `byte` is a live, aligned, writable `u8` from the
		// slice being iterated; a volatile write to it is exactly the
		// store the loop would do anyway, minus the compiler's licence
		// to drop it.
		unsafe { core::ptr::write_volatile(byte as *mut u8, 0u8) };
	}
	core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
pub fn trim<'a>(bytes: &'a [u8], chars: &[u8]) -> &'a [u8] {
	let mut start = 0;
	let mut end = bytes.len();

	while start < end && chars.contains(&bytes[start]) {
		start += 1;
	}
	while end > start && chars.contains(&bytes[end - 1]) {
		end -= 1;
	}
	&bytes[start..end]
}

/// ASCII case folding, and only ASCII: a protocol token is ASCII by
/// definition, and `to_lowercase` is Unicode.
#[inline]
pub fn ascii_ci_eq(a: &[u8], b: &[u8]) -> bool {
	a.len() == b.len()
		&& a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Whether digits are the one spelling of their value (section 8.6.2).
///
/// A leading zero is another spelling of the same number, and above base ten
/// so is a change of case. `[minimal]` is what asks for this; without it the
/// field is NonCanonical and the map says so, which is the honest default --
/// most formats do permit `007`.
///
/// A leading `-` is skipped before the question is asked. It belongs to the
/// spelling of a signed text number, so `-042` is non-minimal for the same
/// reason `042` is -- and it can only reach here from a signed field, an
/// unsigned one refusing the byte at the parse. All six implementations skip
/// it identically, which is what keeps them naming the same check when a
/// frame is refused.
/// Whether a byte is a digit in `radix`: what makes a `0` before it a
/// leading zero, so a scaled `0.5` keeps its zero (26.1205). C's
/// `situ_digit_of` carries the reasoning.
#[inline]
pub fn digit_of(byte: u8, radix: u32) -> bool {
	matches!((byte as char).to_digit(36), Some(digit) if digit < radix)
}

#[inline]
pub fn digits_minimal(bytes: &[u8], radix: u32) -> bool {
	let bytes = if bytes.first() == Some(&b'-') { &bytes[1..] } else { bytes };
	if bytes.is_empty() {
		return false;
	}
	if bytes.len() > 1 && bytes[0] == b'0' && digit_of(bytes[1], radix) {
		return false;
	}
	radix <= 10 || !bytes.iter().any(|&b| (b'A'..=b'F').contains(&b))
}

/// Whether digits follow the schema's spelling rules (26.1166): `SPELL_NO_ZERO`
/// refuses a leading zero, `SPELL_LOWER` an upper-case digit, `SPELL_UPPER` a
/// lower-case one. A leading `-` or `+` is skipped first. C's
/// `situ_digits_spelled` carries the reasoning.
pub const SPELL_NO_ZERO: u32 = 1;
/// See `SPELL_NO_ZERO`.
pub const SPELL_LOWER: u32 = 2;
/// See `SPELL_NO_ZERO`.
pub const SPELL_UPPER: u32 = 4;

/// See `SPELL_NO_ZERO`.
#[inline]
pub fn digits_spelled(bytes: &[u8], radix: u32, rules: u32) -> bool {
	let bytes = match bytes.first() {
		Some(&b'-') | Some(&b'+') => &bytes[1..],
		_ => bytes,
	};
	if bytes.is_empty() {
		return false;
	}
	if rules & SPELL_NO_ZERO != 0 && bytes.len() > 1 && bytes[0] == b'0'
		&& digit_of(bytes[1], radix)
	{
		return false;
	}
	if radix <= 10 {
		return true;
	}
	!bytes.iter().any(|&b| {
		(rules & SPELL_LOWER != 0 && (b'A'..=b'F').contains(&b))
			|| (rules & SPELL_UPPER != 0 && (b'a'..=b'f').contains(&b))
	})
}

/// `parse_uint`, with a leading `+` admitted where the schema says
/// `[plus_sign]` (26.1166). `+` alone and `+-` are still refused.
#[inline]
pub fn parse_uint_plus(bytes: &[u8], radix: u32, max: u64) -> Option<u64> {
	if bytes.len() > 1 && bytes[0] == b'+' && bytes[1] != b'+' && bytes[1] != b'-' {
		return parse_uint(&bytes[1..], radix, max);
	}
	parse_uint(bytes, radix, max)
}

/// The sign spellings `parse_int_signs` admits beyond situ's own (26.1166).
pub const SIGN_PLUS: u32 = 1;
/// See `SIGN_PLUS`.
pub const SIGN_NEG_ZERO: u32 = 2;

/// `parse_int`, admitting a leading `+` and `-0` where the schema says so.
#[inline]
pub fn parse_int_signs(bytes: &[u8], radix: u32, low: i64, high: i64,
		signs: u32) -> Option<i64> {
	if signs & SIGN_PLUS != 0 && bytes.len() > 1 && bytes[0] == b'+'
			&& bytes[1] != b'+' && bytes[1] != b'-' {
		return parse_int(&bytes[1..], radix, low, high);
	}
	if signs & SIGN_NEG_ZERO != 0 && bytes.len() > 1 && bytes[0] == b'-'
			&& bytes[1..].iter().all(|&b| b == b'0') {
		return Some(0);
	}
	parse_int(bytes, radix, low, high)
}

#[inline]
pub fn ascii_valid(bytes: &[u8]) -> bool {
	let mut i = 0;
	while i < bytes.len() {
		if bytes[i] > 0x7F {
			return false;
		}
		i += 1;
	}
	true
}

/// Strict UTF-8, as RFC 3629 requires: `core::str` already refuses overlong
/// forms and surrogate halves, so there is nothing to write here.
#[inline]
pub fn utf8_valid(bytes: &[u8]) -> bool {
	core::str::from_utf8(bytes).is_ok()
}

/// UTF-16 (decision 0044). The code unit's byte order is the encoding's, not
/// the field's, so LE and BE are separate entry points over a shared core. A
/// lone surrogate -- a high or low half with no partner -- decodes to no
/// character and is rejected the way utf8's overlong form is (section 8.8).
#[inline]
fn utf16_valid(bytes: &[u8], big: bool) -> bool {
	if bytes.len() % 2 != 0 {
		return false;
	}
	let unit = |i: usize| -> u32 {
		let (hi, lo) = if big {
			(bytes[i], bytes[i + 1])
		} else {
			(bytes[i + 1], bytes[i])
		};
		((hi as u32) << 8) | (lo as u32)
	};
	let mut i = 0;
	while i < bytes.len() {
		let u = unit(i);
		if (0xD800..=0xDBFF).contains(&u) {
			if i + 4 > bytes.len() {
				return false;
			}
			let low = unit(i + 2);
			if !(0xDC00..=0xDFFF).contains(&low) {
				return false;
			}
			i += 4;
		} else if (0xDC00..=0xDFFF).contains(&u) {
			return false;
		} else {
			i += 2;
		}
	}
	true
}

#[inline]
pub fn utf16le_valid(bytes: &[u8]) -> bool {
	utf16_valid(bytes, false)
}

#[inline]
pub fn utf16be_valid(bytes: &[u8]) -> bool {
	utf16_valid(bytes, true)
}

#[inline]
pub fn bcd_decode(packed: u64, digits: usize) -> u64 {
	let mut value = 0u64;
	let mut i = digits;
	while i > 0 {
		i -= 1;
		value = value * 10 + ((packed >> (4 * i)) & 0xF);
	}
	value
}

#[inline]
pub fn bcd_encode(mut value: u64, digits: usize) -> u64 {
	let mut packed = 0u64;
	let mut i = 0;
	while i < digits {
		packed |= (value % 10) << (4 * i);
		value /= 10;
		i += 1;
	}
	packed
}

#[inline]
pub fn bcd_valid(packed: u64, digits: usize) -> bool {
	let mut i = 0;
	while i < digits {
		if ((packed >> (4 * i)) & 0xF) > 9 {
			return false;
		}
		i += 1;
	}
	true
}

/// Decode one varint at `at`. Returns the value and the bytes it occupied, or
/// `None` if the slice ends mid-value or the value needs more than `max_bytes`.
///
/// A primitive, not a format: what a `tlv` region does with the number it reads
/// is the region's own grammar (section 9.5), and the generated walk carries
/// that. The C runtime once carried a whole tlv cursor with protobuf's wire
/// types written into it, which is the shape this deliberately is not.
#[inline]
pub fn varint_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	let mut acc: u64 = 0;
	let mut shift = 0;
	let mut i = 0;

	while i < max_bytes && at + i < bytes.len() {
		let byte = bytes[at + i];

		if shift < 64 {
			acc |= ((byte & 0x7F) as u64) << shift;
		}
		shift += 7;
		i += 1;

		if byte & 0x80 == 0 {
			return Some((acc, i));
		}
	}

	None
}

/// The number of bytes `value` needs, encoded minimally. What a `minimal`
/// varint type is held to: a longer encoding of the same value is a second
/// encoding, and a schema that declares `minimal` does not admit one.
#[inline]
pub fn varint_len(mut value: u64) -> usize {
	let mut n = 1;
	while value >= 0x80 {
		value >>= 7;
		n += 1;
	}
	n
}

/// Digits filling `out`: false where they do not fit. Upper case and zero
/// padded, as `situ_format_uint`, which is the one spelling `canonical`
/// accepts.
pub fn format_uint(out: &mut [u8], radix: u64, mut value: u64) -> bool {
	if out.is_empty() || !(2..=16).contains(&radix) {
		return false;
	}
	for byte in out.iter_mut().rev() {
		let digit = (value % radix) as u8;
		*byte = if digit < 10 { b'0' + digit } else { b'A' + digit - 10 };
		value /= radix;
	}
	value == 0
}

/// `format_uint` with `-` for a negative value, and never `+` or `-0`. `out`
/// is the whole field, sign included.
pub fn format_int(out: &mut [u8], radix: u64, value: i64) -> bool {
	if value >= 0 {
		return format_uint(out, radix, value as u64);
	}
	if out.len() < 2 {
		return false;
	}
	out[0] = b'-';
	format_uint(&mut out[1..], radix, value.unsigned_abs())
}

/// Encode one varint minimally: bytes written, or 0 if `out` is too small.
#[inline]
pub fn varint_put(out: &mut [u8], mut value: u64) -> usize {
	let n = varint_len(value);
	if n > out.len() {
		return 0;
	}
	for byte in out.iter_mut().take(n - 1) {
		*byte = ((value & 0x7F) | 0x80) as u8;
		value >>= 7;
	}
	out[n - 1] = (value & 0x7F) as u8;
	n
}

/// Encode one be128 varint: bytes written, or 0 if it cannot be. A value too
/// wide for the format is a refusal rather than a truncated encoding:
/// `varint_be_len` clamps to `max_bytes`, so the high bits would otherwise be
/// dropped and a different number written.
#[inline]
pub fn varint_be_put(out: &mut [u8], value: u64, max_bytes: usize,
		terminal_bits: u32) -> usize {
	let n = varint_be_len(value, max_bytes, terminal_bits);
	if n > out.len() || n > max_bytes {
		return 0;
	}
	let mut rest = value;
	if terminal_bits == 8 && n == max_bytes {
		out[n - 1] = (rest & 0xFF) as u8;
		rest >>= 8;
	} else {
		out[n - 1] = (rest & 0x7F) as u8;
		rest >>= 7;
	}
	for i in (1..n).rev() {
		out[i - 1] = ((rest & 0x7F) | 0x80) as u8;
		rest >>= 7;
	}
	if rest == 0 { n } else { 0 }
}

/// ZigZag, as protobuf's sint32 and sint64 use it: a small magnitude stays
/// short whether it is positive or negative.
#[inline]
pub fn zigzag_decode(raw: u64) -> i64 {
	((raw >> 1) as i64) ^ -((raw & 1) as i64)
}

#[inline]
pub fn zigzag_encode(value: i64) -> u64 {
	((value << 1) ^ (value >> 63)) as u64
}

/// Signed LEB128, DWARF's and WebAssembly's: bit six of the last group is the
/// sign. A signed value reaches an accessor in the zigzag form, so this hands
/// that over. None where it is cut short, too long, or a tenth byte says
/// anything but the sign.
#[inline]
pub fn varint_sleb_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	let mut acc: u64 = 0;
	for i in 0..max_bytes {
		let byte = *bytes.get(at.checked_add(i)?)?;
		let group = u64::from(byte & 0x7F);
		let shift = 7 * i as u32;
		if shift >= 64 || (shift == 63 && group != 0 && group != 0x7F) {
			return None;
		}
		acc |= group << shift;
		if byte & 0x80 == 0 {
			if shift + 7 < 64 && byte & 0x40 != 0 {
				acc |= u64::MAX << (shift + 7);
			}
			return Some((zigzag_encode(acc as i64), i + 1));
		}
	}
	None
}

/// The shortest encoding under `varint_sleb_get`, of the zigzag form.
#[inline]
pub fn varint_sleb_len(raw: u64) -> usize {
	let mut rest = raw >> 1;
	let mut n = 1;
	while rest >= 0x40 {
		rest >>= 7;
		n += 1;
	}
	n
}

/// Encode signed LEB128 minimally: bytes written, or 0 for want of room.
#[inline]
pub fn varint_sleb_put(out: &mut [u8], raw: u64) -> usize {
	let total = varint_sleb_len(raw);
	if total > out.len() {
		return 0;
	}
	let mut held = zigzag_decode(raw);
	for (i, slot) in out[..total].iter_mut().enumerate() {
		*slot = (held & 0x7F) as u8 | if i + 1 < total { 0x80 } else { 0 };
		held >>= 7;
	}
	total
}

/// How wide an EBML number is, from its first byte: 0 for a zero byte.
#[inline]
fn ebml_width(first: u8) -> usize {
	if first == 0 { 0 } else { first.leading_zeros() as usize + 1 }
}

/// EBML's number, RFC 8794 section 4: the marker bit says the width, and what
/// follows it is the value, high byte first. All value bits set is the
/// reserved "unknown" of a size, and reads as that number.
#[inline]
pub fn varint_ebml_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	let first = *bytes.get(at)?;
	let n = ebml_width(first);
	if n == 0 || n > max_bytes {
		return None;
	}
	let held = bytes.get(at..at.checked_add(n)?)?;
	let mut acc = u64::from(first) & (0xFF >> n);
	for byte in &held[1..] {
		acc = (acc << 8) | u64::from(*byte);
	}
	Some((acc, n))
}

/// The shortest encoding: all ones at a width is the reserved value, so it
/// takes the next, and the widest holds the "unknown" a writer means.
#[inline]
pub fn varint_ebml_len(value: u64) -> usize {
	let mut n: u32 = 1;
	while n < 8 && value >= (1u64 << (7 * n)) - 1 {
		n += 1;
	}
	n as usize
}

/// Encode an EBML number minimally: bytes written, or 0 for want of room or a
/// value past fifty-six bits.
#[inline]
pub fn varint_ebml_put(out: &mut [u8], value: u64) -> usize {
	let n = varint_ebml_len(value);
	if n > out.len() || value >= 1u64 << 56 {
		return 0;
	}
	out[..n].copy_from_slice(&value.to_be_bytes()[8 - n..]);
	out[0] |= 0x80 >> (n - 1);
	n
}

/// An EBML element ID: the same bytes with the marker kept.
#[inline]
pub fn varint_ebml_id_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	let n = ebml_width(*bytes.get(at)?);
	if n == 0 || n > max_bytes {
		return None;
	}
	let held = bytes.get(at..at.checked_add(n)?)?;
	Some((held.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)), n))
}

/// How wide an ID is, or 0 where its top byte's marker does not stand where
/// the value's width puts it.
#[inline]
pub fn varint_ebml_id_len(value: u64) -> usize {
	let mut n: u32 = 1;
	while n < 8 && value >> (8 * n) != 0 {
		n += 1;
	}
	if ebml_width((value >> (8 * (n - 1))) as u8) == n as usize { n as usize } else { 0 }
}

/// Encode an EBML ID: bytes written, or 0 for want of room or for no ID.
#[inline]
pub fn varint_ebml_id_put(out: &mut [u8], value: u64) -> usize {
	let n = varint_ebml_id_len(value);
	if n == 0 || n > out.len() {
		return 0;
	}
	out[..n].copy_from_slice(&value.to_be_bytes()[8 - n..]);
	n
}

/// A number written as UTF-8 writes a code point, to FLAC's seven bytes and
/// thirty-six bits. None where it is cut short, says more than `max_bytes`, or
/// a byte is not what its place needs.
#[inline]
pub fn varint_utf8_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	let first = *bytes.get(at)?;
	if first < 0x80 {
		return Some((u64::from(first), 1));
	}
	let n = first.leading_ones() as usize;
	if !(2..=7).contains(&n) || n > max_bytes {
		return None;
	}
	let held = bytes.get(at..at.checked_add(n)?)?;
	let mut acc = u64::from(first) & (0x7F >> n);
	for byte in &held[1..] {
		if byte & 0xC0 != 0x80 {
			return None;
		}
		acc = (acc << 6) | u64::from(byte & 0x3F);
	}
	Some((acc, n))
}

/// The shortest encoding, or 0 for a value past thirty-six bits.
#[inline]
pub fn varint_utf8_len(value: u64) -> usize {
	if value < 0x80 {
		return 1;
	}
	(2..=7u32).find(|n| value < 1u64 << (5 * n + 1)).map_or(0, |n| n as usize)
}

/// Encode one minimally: bytes written, or 0 if it cannot be.
#[inline]
pub fn varint_utf8_put(out: &mut [u8], value: u64) -> usize {
	let n = varint_utf8_len(value);
	if n == 0 || n > out.len() {
		return 0;
	}
	if n == 1 {
		out[0] = value as u8;
		return 1;
	}
	let mut rest = value;
	for slot in out[1..n].iter_mut().rev() {
		*slot = 0x80 | (rest & 0x3F) as u8;
		rest >>= 6;
	}
	out[0] = (0xFF00u32 >> n) as u8 | rest as u8;
	n
}

/// Base-128 where a following group adds one first, so no number has two
/// spellings: git's offset of a delta's base, and Bitcoin Core's VARINT.
#[inline]
pub fn varint_bijective_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	let mut acc: u64 = 0;
	for i in 0..max_bytes {
		let byte = *bytes.get(at.checked_add(i)?)?;
		if i != 0 {
			acc = acc.checked_add(1)?;
			if acc >> 57 != 0 {
				return None;
			}
		}
		acc = (acc << 7) | u64::from(byte & 0x7F);
		if byte & 0x80 == 0 {
			return Some((acc, i + 1));
		}
	}
	None
}

/// Its only encoding's length.
#[inline]
pub fn varint_bijective_len(value: u64) -> usize {
	let mut rest = value;
	let mut n = 1;
	while rest >= 0x80 {
		rest = (rest >> 7) - 1;
		n += 1;
	}
	n
}

/// Encode one: bytes written, or 0 for want of room.
#[inline]
pub fn varint_bijective_put(out: &mut [u8], value: u64) -> usize {
	let total = varint_bijective_len(value);
	if total > out.len() {
		return 0;
	}
	let mut rest = value;
	let mut i = total - 1;
	out[i] = (rest & 0x7F) as u8;
	while rest >= 0x80 {
		rest = (rest >> 7) - 1;
		i -= 1;
		out[i] = 0x80 | (rest & 0x7F) as u8;
	}
	total
}

/// Bytes that add up, each 255 but the last: LZ4's longer lengths, H.264's SEI
/// type and size, Xiph's lacing. None where it is cut short or past `max_bits`
/// bits, of which there are at most 32.
#[inline]
pub fn varint_lacing_get(bytes: &[u8], at: usize, max_bits: u32) -> Option<(u64, usize)> {
	let most = (1u64 << max_bits) - 1;
	let mut acc: u64 = 0;
	for (i, byte) in bytes.get(at..)?.iter().enumerate() {
		acc += u64::from(*byte);
		if acc > most {
			return None;
		}
		if *byte != 0xFF {
			return Some((acc, i + 1));
		}
	}
	None
}

/// Its only encoding's length.
#[inline]
pub fn varint_lacing_len(value: u64) -> usize {
	(value / 0xFF) as usize + 1
}

/// Encode one: bytes written, or 0 for want of room.
#[inline]
pub fn varint_lacing_put(out: &mut [u8], value: u64) -> usize {
	let total = varint_lacing_len(value);
	if total > out.len() {
		return 0;
	}
	out[..total - 1].fill(0xFF);
	out[total - 1] = (value % 0xFF) as u8;
	total
}

/// Base-128, low group first, whose first group is the low `prefix` bits of a
/// byte shared with fields: git's pack entry. The top bit is the continuation
/// as in any other, and only the bits between are the fields'.
#[inline]
pub fn varint_lebprefix_get(bytes: &[u8], at: usize, prefix: u32, max_bytes: usize)
		-> Option<(u64, usize)> {
	let first = *bytes.get(at)?;
	if max_bytes == 0 {
		return None;
	}
	let mut acc = u64::from(first) & ((1u64 << prefix) - 1);
	if first & 0x80 == 0 {
		return Some((acc, 1));
	}
	let mut shift = prefix;
	for i in 1..max_bytes {
		let byte = *bytes.get(at.checked_add(i)?)?;
		let group = u64::from(byte & 0x7F);
		if shift >= 64 || (group << shift) >> shift != group {
			if group != 0 {
				return None;
			}
		} else {
			acc |= group << shift;
		}
		shift += 7;
		if byte & 0x80 == 0 {
			return Some((acc, i + 1));
		}
	}
	None
}

/// The shortest encoding under `varint_lebprefix_get`.
#[inline]
pub fn varint_lebprefix_len(value: u64, prefix: u32) -> usize {
	let mut rest = value >> prefix;
	let mut n = 1;
	while rest != 0 {
		rest >>= 7;
		n += 1;
	}
	n
}

/// Encode one minimally, keeping the bits between the continuation and the
/// prefix: bytes written, or 0 for want of room.
#[inline]
pub fn varint_lebprefix_put(out: &mut [u8], value: u64, prefix: u32) -> usize {
	let total = varint_lebprefix_len(value, prefix);
	if total > out.len() {
		return 0;
	}
	let mask = (1u8 << prefix) - 1;
	out[0] = (out[0] & 0x7F & !mask) | (value as u8 & mask)
		| if total > 1 { 0x80 } else { 0 };
	let mut rest = value >> prefix;
	for (i, slot) in out[1..total].iter_mut().enumerate() {
		*slot = (rest & 0x7F) as u8 | if i + 2 < total { 0x80 } else { 0 };
		rest >>= 7;
	}
	total
}

/// A marked integer's table: a first byte below `direct` is the value, and
/// marker `first + i` says `widths[i]` bytes hold it.
struct Marked {
	direct: u8,
	first: u8,
	widths: &'static [usize],
	big: bool,
	/// The first byte's bits this number has. The others are another field's.
	mask: u8,
}

const DER: Marked = Marked { direct: 0x80, first: 0x81,
                             widths: &[1, 2, 3, 4, 5, 6, 7, 8], big: true,
                             mask: 0xFF };
const COMPACTSIZE: Marked = Marked { direct: 0xFD, first: 0xFD,
                                     widths: &[2, 4, 8], big: false,
                                     mask: 0xFF };
const LENENC: Marked = Marked { direct: 0xFB, first: 0xFC,
                                widths: &[2, 3, 8], big: false, mask: 0xFF };
const CBOR: Marked = Marked { direct: 24, first: 24, widths: &[1, 2, 4, 8],
                              big: true, mask: 0x1F };
const WEBSOCKET: Marked = Marked { direct: 126, first: 126, widths: &[2, 8],
                                   big: true, mask: 0x7F };

fn marked_get(form: &Marked, bytes: &[u8], at: usize, max_bytes: usize)
		-> Option<(u64, usize)> {
	let byte = *bytes.get(at)? & form.mask;

	if byte < form.direct {
		return Some((byte as u64, 1));
	}
	if byte < form.first {
		return None;
	}

	let n = *form.widths.get((byte - form.first) as usize)?;
	if n + 1 > max_bytes || n + 1 > bytes.len() - at {
		return None;
	}

	let mut acc: u64 = 0;
	for (i, one) in bytes[at + 1..at + 1 + n].iter().enumerate() {
		acc |= (*one as u64) << (8 * if form.big { n - 1 - i } else { i });
	}
	Some((acc, n + 1))
}

fn marked_len(form: &Marked, value: u64) -> usize {
	if value < form.direct as u64 {
		return 1;
	}
	for n in form.widths {
		if *n >= 8 || value < 1u64 << (8 * *n) {
			return *n + 1;
		}
	}
	0
}

fn marked_put(form: &Marked, out: &mut [u8], value: u64) -> usize {
	let total = marked_len(form, value);

	if total == 0 || total > out.len() {
		return 0;
	}
	if total == 1 {
		out[0] = (out[0] & !form.mask) | value as u8;
		return 1;
	}

	let n = total - 1;
	let at = form.widths.iter().position(|one| *one == n).unwrap_or(0);
	out[0] = (out[0] & !form.mask) | (form.first + at as u8);
	for i in 0..n {
		out[1 + i] = (value >> (8 * if form.big { n - 1 - i } else { i })) as u8;
	}
	total
}

/// An integer in the low `prefix` bits of a byte, where all of them set says
/// base-128 groups follow: high first and alone the value under `big`, a BER
/// tag number; low first and added to the prefix otherwise, HPACK's.
fn prefixed_get(bytes: &[u8], at: usize, prefix: u32, big: bool, max_bytes: usize)
		-> Option<(u64, usize)> {
	let mask = ((1u32 << prefix) - 1) as u8;
	let lead = *bytes.get(at)? & mask;

	if lead != mask {
		return Some((lead as u64, 1));
	}

	let mut acc: u64 = 0;
	let mut i = 1;
	while i < max_bytes && at + i < bytes.len() {
		let byte  = bytes[at + i];
		let group = (byte & 0x7F) as u64;

		if big {
			if acc >> 57 != 0 {
				return None;
			}
			acc = (acc << 7) | group;
		} else {
			let shift = 7 * (i as u32 - 1);
			if shift >= 64 || (group << shift) >> shift != group {
				if group != 0 {
					return None;
				}
			} else {
				acc |= group << shift;
			}
		}
		if byte & 0x80 == 0 {
			if !big {
				acc = acc.checked_add(mask as u64)?;
			}
			return Some((acc, i + 1));
		}
		i += 1;
	}
	None
}

fn prefixed_len(value: u64, prefix: u32, big: bool) -> usize {
	let mask = (1u64 << prefix) - 1;

	if value < mask {
		return 1;
	}
	let mut rest = if big { value } else { value - mask };
	let mut n = 1;
	loop {
		n += 1;
		rest >>= 7;
		if rest == 0 {
			return n;
		}
	}
}

fn prefixed_put(out: &mut [u8], value: u64, prefix: u32, big: bool) -> usize {
	let mask  = (1u64 << prefix) - 1;
	let total = prefixed_len(value, prefix, big);

	if total > out.len() {
		return 0;
	}
	if total == 1 {
		out[0] = (out[0] & !(mask as u8)) | value as u8;
		return 1;
	}
	out[0] |= mask as u8;

	let rest = if big { value } else { value - mask };
	for (i, slot) in out.iter_mut().enumerate().take(total).skip(1) {
		let group = if big { total - 1 - i } else { i - 1 };
		let more  = if i + 1 < total { 0x80 } else { 0 };
		*slot = ((rest >> (7 * group as u32)) & 0x7F) as u8 | more;
	}
	total
}

/// HPACK's integer, RFC 7541 5.1.
#[inline]
pub fn varint_hpack_get(bytes: &[u8], at: usize, prefix: u32, max_bytes: usize)
		-> Option<(u64, usize)> {
	prefixed_get(bytes, at, prefix, false, max_bytes)
}

/// The shortest encoding under `varint_hpack_get`.
#[inline]
pub fn varint_hpack_len(value: u64, prefix: u32) -> usize {
	prefixed_len(value, prefix, false)
}

/// Encode HPACK's integer minimally, keeping the bits above the prefix.
#[inline]
pub fn varint_hpack_put(out: &mut [u8], value: u64, prefix: u32) -> usize {
	prefixed_put(out, value, prefix, false)
}

/// A BER tag number, X.690 8.1.2.
#[inline]
pub fn varint_bertag_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	prefixed_get(bytes, at, 5, true, max_bytes)
}

/// The shortest encoding under `varint_bertag_get`.
#[inline]
pub fn varint_bertag_len(value: u64) -> usize {
	prefixed_len(value, 5, true)
}

/// Encode a BER tag number minimally, keeping the class and form.
#[inline]
pub fn varint_bertag_put(out: &mut [u8], value: u64) -> usize {
	prefixed_put(out, value, 5, true)
}

/// CBOR's head, RFC 8949 3: the low five bits of the first byte.
#[inline]
pub fn varint_cbor_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	marked_get(&CBOR, bytes, at, max_bytes)
}

/// The shortest encoding under `varint_cbor_get`.
#[inline]
pub fn varint_cbor_len(value: u64) -> usize {
	marked_len(&CBOR, value)
}

/// Encode CBOR's head minimally, keeping the major type.
#[inline]
pub fn varint_cbor_put(out: &mut [u8], value: u64) -> usize {
	marked_put(&CBOR, out, value)
}

/// A WebSocket payload length, RFC 6455 5.2: the low seven bits of the
/// first byte, beside the mask flag.
#[inline]
pub fn varint_websocket_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	marked_get(&WEBSOCKET, bytes, at, max_bytes)
}

/// The shortest encoding under `varint_websocket_get`.
#[inline]
pub fn varint_websocket_len(value: u64) -> usize {
	marked_len(&WEBSOCKET, value)
}

/// Encode a WebSocket payload length minimally, keeping the mask flag.
#[inline]
pub fn varint_websocket_put(out: &mut [u8], value: u64) -> usize {
	marked_put(&WEBSOCKET, out, value)
}

/// A definite length, X.690 8.1.3.
#[inline]
pub fn varint_der_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	marked_get(&DER, bytes, at, max_bytes)
}

/// The shortest encoding under `varint_der_get`.
#[inline]
pub fn varint_der_len(value: u64) -> usize {
	marked_len(&DER, value)
}

/// Encode a definite length.
#[inline]
pub fn varint_der_put(out: &mut [u8], value: u64) -> usize {
	marked_put(&DER, out, value)
}

/// Bitcoin's CompactSize.
#[inline]
pub fn varint_compactsize_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	marked_get(&COMPACTSIZE, bytes, at, max_bytes)
}

/// The shortest encoding under `varint_compactsize_get`.
#[inline]
pub fn varint_compactsize_len(value: u64) -> usize {
	marked_len(&COMPACTSIZE, value)
}

/// Encode a CompactSize.
#[inline]
pub fn varint_compactsize_put(out: &mut [u8], value: u64) -> usize {
	marked_put(&COMPACTSIZE, out, value)
}

/// MySQL's length-encoded integer.
#[inline]
pub fn varint_lenenc_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	marked_get(&LENENC, bytes, at, max_bytes)
}

/// The shortest encoding under `varint_lenenc_get`.
#[inline]
pub fn varint_lenenc_len(value: u64) -> usize {
	marked_len(&LENENC, value)
}

/// Encode a length-encoded integer.
#[inline]
pub fn varint_lenenc_put(out: &mut [u8], value: u64) -> usize {
	marked_put(&LENENC, out, value)
}

/// Decode one QUIC varint (RFC 9000, section 16): the top two bits of the first
/// byte say one, two, four or eight bytes and the rest is the value, high byte
/// first.
#[inline]
pub fn varint_quic_get(bytes: &[u8], at: usize, max_bytes: usize) -> Option<(u64, usize)> {
	let first = *bytes.get(at)?;
	let n = 1usize << (first >> 6);

	if n > max_bytes || n > bytes.len() - at {
		return None;
	}

	let mut acc = (first & 0x3F) as u64;
	for byte in &bytes[at + 1..at + n] {
		acc = (acc << 8) | *byte as u64;
	}

	Some((acc, n))
}

/// The shortest encoding of a value under `varint_quic_get`.
#[inline]
pub fn varint_quic_len(value: u64) -> usize {
	if value < 1 << 6 {
		1
	} else if value < 1 << 14 {
		2
	} else if value < 1 << 30 {
		4
	} else {
		8
	}
}

/// Encode one QUIC varint minimally: bytes written, or 0 for want of room or
/// a value past sixty-two bits.
#[inline]
pub fn varint_quic_put(out: &mut [u8], value: u64) -> usize {
	let n = varint_quic_len(value);

	if n > out.len() || value >= 1 << 62 {
		return 0;
	}

	for (i, byte) in out[..n].iter_mut().enumerate() {
		*byte = (value >> (8 * (n - 1 - i))) as u8;
	}
	out[0] |= (n.trailing_zeros() as u8) << 6;
	n
}

/// Decode one big-endian base-128 varint: the high group first, otherwise the
/// same shape as leb128. ASN.1's identifier octets, MIDI's delta times and
/// SQLite's record varints are all this.
///
/// `max_bytes` is where the encoding stops and `terminal_bits` is what the last
/// permitted byte carries. Where that is eight there is no spare bit for a
/// continuation flag, so the byte is read whole and ends the value whatever its
/// high bit says -- SQLite's ninth byte, and the reason nine bytes hold
/// sixty-four bits where seven-bit groups would need ten.
#[inline]
pub fn varint_be_get(bytes: &[u8], at: usize, max_bytes: usize,
		terminal_bits: u32) -> Option<(u64, usize)> {
	let mut acc: u64 = 0;
	let mut i = 0;

	while i < max_bytes && at + i < bytes.len() {
		let byte = bytes[at + i];

		if terminal_bits == 8 && i + 1 == max_bytes {
			return Some(((acc << 8) | byte as u64, i + 1));
		}

		acc = (acc << 7) | (byte & 0x7F) as u64;
		i += 1;

		if byte & 0x80 == 0 {
			return Some((acc, i));
		}
	}

	None
}

/// The bytes `value` needs under `varint_be_get`'s rules, for the minimality
/// check: a longer encoding of one value is a second encoding.
#[inline]
pub fn varint_be_len(mut value: u64, max_bytes: usize, terminal_bits: u32) -> usize {
	let mut n = 1;
	while value >= 0x80 {
		value >>= 7;
		n += 1;
	}
	if terminal_bits == 8 && n > max_bytes {
		n = max_bytes;
	}
	n
}

/// The bound every leaf of a size expression is held to (14.2b).
pub const LEAF_MAX: i64 = 0x7FFF_FFFF;

/// One number of a table, and 0 past its last (26.2038). Of the index's own
/// type, which is the arithmetic's around it: an `i64`, an `i128` where a
/// product may not fit one, and a `usize` beside an argument.
#[must_use]
pub fn lookup<N>(table: &[u32], index: N) -> N
where
	N: TryInto<usize> + TryFrom<u32> + Default,
{
	index.try_into().ok().and_then(|at| table.get(at))
		.and_then(|&held| N::try_from(held).ok()).unwrap_or_default()
}

/// A read whole, for `popcount`: a bitmap is not a length (26.899).
#[must_use]
pub fn bits_u(value: u64) -> i64 {
	value as i64
}

/// `bits_u`'s sibling for a signed read, which has nothing to change: a call,
/// so that what is generated needs no parentheses around a cast.
#[must_use]
pub fn bits_i(value: i64) -> i64 {
	value
}

/// One leaf of a size expression, held to `LEAF_MAX`.
///
/// Two names rather than one, for C's reason: a `u64` above the bound is a
/// huge length and an `i64` below zero is a negative one, and `as i64` on the
/// first produces the second. The bound has to be applied in the domain the
/// value was read in.
#[must_use]
pub fn leaf_u(value: u64) -> i64 {
	if value > LEAF_MAX as u64 { LEAF_MAX } else { value as i64 }
}

/// `leaf_u`'s sibling, saturating at `i64::MAX` rather than at `LEAF_MAX`.
///
/// A byte count handed to a caller saturates at the type's own maximum, where
/// a leaf that places a member is held to `LEAF_MAX`. `as i64` will not do:
/// a varint a lying message sets to 1.6e19 becomes negative, and the clamp
/// after it reads zero.
#[must_use]
pub fn saturate_i64(value: u64) -> i64 {
	if value > i64::MAX as u64 { i64::MAX } else { value as i64 }
}

#[must_use]
pub fn leaf_i(value: i64) -> i64 {
	value.clamp(-LEAF_MAX, LEAF_MAX)
}

/// A read held to 2^`bits` - 1, where a size divides or compares it: C's
/// `situ_upto_u64`, and why is there.
#[must_use]
pub fn upto_u(bits: u32, value: u64) -> i64 {
	let most = (1u64 << bits) - 1;
	if value > most { most as i64 } else { value as i64 }
}

#[must_use]
pub fn upto_i(bits: u32, value: i64) -> i64 {
	let most = (1i64 << bits) - 1;
	value.clamp(-most, most)
}

/// A computed length: negative reads as zero, and a result past `u32`
/// saturates rather than truncating. See `situ_nonneg_u32` for both halves.
#[must_use]
pub fn nonneg(value: i64) -> usize {
	if value <= 0 { 0 } else if value > u32::MAX as i64 { u32::MAX as usize }
	else { value as usize }
}

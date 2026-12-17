"""The Rust a `lz77` kernel generates (26.1532): C's decoder, in safe Rust.

`codegen/c/lz77.py` has the reasons; what is written here is the same
algorithm with the same refusals, in `core` alone and without `unsafe`.
"""
from __future__ import annotations

from situc import ast
from situc.codegen.c.lz77 import (DISTANCE_BASE, DISTANCE_EXTRA, LENGTH_BASE,
                                  LENGTH_EXTRA, LENGTH_ORDER, code_of, rows)
from situc.codegen.c.names import c_name


def generate(decl: ast.CodecDecl) -> list[str]:
	code = code_of(decl)
	name = c_name(decl.name).lower()
	text = (_LZ4 if code == "lz4_block"
	        else _INFLATE + (_ZLIB if code == "zlib" else _RAW))
	camel = "".join(part.capitalize() for part in name.split("_"))
	for mark, values in (("LBASE", LENGTH_BASE), ("LEXTRA", LENGTH_EXTRA),
	                     ("DBASE", DISTANCE_BASE), ("DEXTRA", DISTANCE_EXTRA),
	                     ("ORDER", LENGTH_ORDER)):
		text = text.replace(f"\t@{mark}", "\n".join(rows(values)))
	text = (text.replace("NAME", name).replace("CAMEL", camel)
	        .replace("UPPER", name.upper()))
	return ["", *text.strip("\n").split("\n")]


_INFLATE = r"""
// RFC 1951's deflate, decoded into the caller's slice, which is also its
// window. About 2.5 KB of stack for the code tables and nothing else.
struct CAMELBits<'a> {
	input: &'a [u8],
	at:    usize,
	hold:  u32,
	have:  u32,
}

impl CAMELBits<'_> {
	fn refill(&mut self) {
		while self.have <= 24 {
			let Some(&byte) = self.input.get(self.at) else {
				return;
			};
			self.hold |= u32::from(byte) << self.have;
			self.at += 1;
			self.have += 8;
		}
	}

	/// `count` bits, at most 16, or the refusal of reading past the input.
	fn take(&mut self, count: u32) -> Result<usize> {
		self.refill();
		if self.have < count {
			return Err(situ_rt::Error::Constraint);
		}
		let value = self.hold & ((1 << count) - 1);
		self.hold >>= count;
		self.have -= count;
		Ok(value as usize)
	}
}

// A canonical Huffman code: how many codes have each length, the symbols in
// code order, and the short codes looked up whole -- the symbol above four
// bits of length, 0 where the code is longer or is none.
struct CAMELCode<const SYMBOLS: usize, const FAST: usize> {
	count:  [u16; 16],
	symbol: [u16; SYMBOLS],
	fast:   [u16; FAST],
}

impl<const SYMBOLS: usize, const FAST: usize> CAMELCode<SYMBOLS, FAST> {
	fn new() -> Self {
		CAMELCode { count: [0; 16], symbol: [0; SYMBOLS], fast: [0; FAST] }
	}

	/// The next symbol, refusing the end of the input and bits that are no
	/// code.
	fn read(&self, bits: &mut CAMELBits<'_>) -> Result<usize> {
		bits.refill();
		let entry = self.fast[bits.hold as usize & (FAST - 1)];
		if entry != 0 {
			let size = u32::from(entry & 15);
			if size > bits.have {
				return Err(situ_rt::Error::Constraint);
			}
			bits.hold >>= size;
			bits.have -= size;
			return Ok(usize::from(entry >> 4));
		}
		let (mut value, mut first, mut index) = (0usize, 0usize, 0usize);
		for (size, &many) in (1u32..).zip(&self.count[1..]) {
			if size > bits.have {
				break;
			}
			let many = usize::from(many);
			value |= (bits.hold >> (size - 1)) as usize & 1;
			if value < first + many {
				bits.hold >>= size;
				bits.have -= size;
				return Ok(usize::from(self.symbol[index + value - first]));
			}
			index += many;
			first = (first + many) << 1;
			value <<= 1;
		}
		Err(situ_rt::Error::Constraint)
	}

	/// Build the code from its lengths. Over-subscribed is refused, and so
	/// is an incomplete one unless it is one code of one bit, or none, where
	/// `partial` admits that.
	fn build(&mut self, lengths: &[u8], partial: bool) -> Result<()> {
		self.count = [0; 16];
		for &size in lengths {
			self.count[usize::from(size)] += 1;
		}
		self.count[0] = 0;
		let (mut offset, mut next) = ([0usize; 16], [0usize; 16]);
		let (mut left, mut longest) = (1i32, 0usize);
		for size in 1..16 {
			left = left * 2 - i32::from(self.count[size]);
			if left < 0 {
				return Err(situ_rt::Error::Constraint);
			}
			if self.count[size] != 0 {
				longest = size;
			}
			let before = usize::from(self.count[size - 1]);
			offset[size] = offset[size - 1] + before;
			next[size] = (next[size - 1] + before) << 1;
		}
		if left > 0 && (!partial || longest > 1) {
			return Err(situ_rt::Error::Constraint);
		}
		self.fast = [0; FAST];
		for (one, &size) in (0u16..).zip(lengths) {
			let size = usize::from(size);
			if size == 0 {
				continue;
			}
			self.symbol[offset[size]] = one;
			offset[size] += 1;
			let value = next[size];
			next[size] += 1;
			if 1 << size > FAST {
				continue;
			}
			// Codes arrive most significant bit first, and everything else
			// least: turned round, the code is the low bits of `hold`.
			let mut turned = 0;
			for bit in 0..size {
				turned |= ((value >> bit) & 1) << (size - 1 - bit);
			}
			while turned < FAST {
				self.fast[turned] = (one << 4) | size as u16;
				turned += 1 << size;
			}
		}
		Ok(())
	}
}

struct CAMELCodes {
	length:   CAMELCode<288, 512>,
	distance: CAMELCode<32, 128>,
	fixed:    bool,
}

impl CAMELCodes {
	fn set_fixed(&mut self) -> Result<()> {
		if self.fixed {
			return Ok(()); // a stream of empty fixed blocks builds them once
		}
		let mut lengths = [8u8; 288];
		lengths[144..256].fill(9);
		lengths[256..280].fill(7);
		self.length.build(&lengths, false)?;
		self.distance.build(&[5; 32], false)?;
		self.fixed = true;
		Ok(())
	}

	fn set_dynamic(&mut self, bits: &mut CAMELBits<'_>) -> Result<()> {
		let literals  = bits.take(5)? + 257;
		let distances = bits.take(5)? + 1;
		let stated    = bits.take(4)? + 4;
		if literals > 286 || distances > 30 {
			return Err(situ_rt::Error::Constraint);
		}
		let mut lengths = [0u8; 320];
		for &at in &UPPER_ORDER[..stated] {
			lengths[at] = bits.take(3)? as u8;
		}
		// The lengths' own code, in the tables the block's will replace.
		self.fixed = false;
		self.length.build(&lengths[..19], false)?;
		let many = literals + distances;
		let mut one = 0;
		while one < many {
			let symbol = self.length.read(bits)?;
			if symbol < 16 {
				lengths[one] = symbol as u8;
				one += 1;
				continue;
			}
			let (size, repeat) = match symbol {
				16 if one == 0 => return Err(situ_rt::Error::Constraint),
				16 => (lengths[one - 1], bits.take(2)? + 3),
				17 => (0, bits.take(3)? + 3),
				_  => (0, bits.take(7)? + 11),
			};
			if repeat > many - one {
				return Err(situ_rt::Error::Constraint);
			}
			lengths[one..one + repeat].fill(size);
			one += repeat;
		}
		if lengths[256] == 0 {
			return Err(situ_rt::Error::Constraint); // it could not end
		}
		self.length.build(&lengths[..literals], true)?;
		self.distance.build(&lengths[literals..many], true)
	}
}

const UPPER_ORDER: [usize; 19] = [
	@ORDER
];
const UPPER_LENGTH_BASE: [u16; 29] = [
	@LBASE
];
const UPPER_LENGTH_EXTRA: [u32; 29] = [
	@LEXTRA
];
const UPPER_DISTANCE_BASE: [u16; 30] = [
	@DBASE
];
const UPPER_DISTANCE_EXTRA: [u32; 30] = [
	@DEXTRA
];

fn NAME_stored(bits: &mut CAMELBits<'_>, out: &mut [u8], at: usize)
		-> Result<usize> {
	// To the byte the block starts at, with whole bytes given back.
	bits.at -= bits.have as usize / 8;
	bits.hold = 0;
	bits.have = 0;
	let rest = &bits.input[bits.at..];
	let &[a, b, c, d, ..] = rest else {
		return Err(situ_rt::Error::Constraint);
	};
	let size = u16::from_le_bytes([a, b]);
	if size ^ u16::from_le_bytes([c, d]) != 0xFFFF {
		return Err(situ_rt::Error::Constraint);
	}
	let size = usize::from(size);
	let held = rest.get(4..4 + size).ok_or(situ_rt::Error::Constraint)?;
	out.get_mut(at..at + size).ok_or(situ_rt::Error::Bounds)?
		.copy_from_slice(held);
	bits.at += 4 + size;
	Ok(at + size)
}

fn NAME_coded(bits: &mut CAMELBits<'_>, codes: &CAMELCodes,
		out: &mut [u8], mut at: usize) -> Result<usize> {
	loop {
		let symbol = codes.length.read(bits)?;
		if symbol < 256 {
			*out.get_mut(at).ok_or(situ_rt::Error::Bounds)? = symbol as u8;
			at += 1;
			continue;
		}
		if symbol == 256 {
			return Ok(at);
		}
		let symbol = symbol - 257;
		if symbol > 28 {
			return Err(situ_rt::Error::Constraint);
		}
		let size = usize::from(UPPER_LENGTH_BASE[symbol])
			+ bits.take(UPPER_LENGTH_EXTRA[symbol])?;
		let symbol = codes.distance.read(bits)?;
		if symbol > 29 {
			return Err(situ_rt::Error::Constraint);
		}
		let back = usize::from(UPPER_DISTANCE_BASE[symbol])
			+ bits.take(UPPER_DISTANCE_EXTRA[symbol])?;
		if back > at {
			return Err(situ_rt::Error::Constraint); // before the first byte
		}
		if size > out.len().saturating_sub(at) {
			return Err(situ_rt::Error::Bounds);
		}
		if back >= size {
			out.copy_within(at - back..at - back + size, at);
		} else {
			// Byte by byte: the copy reads what it has just written, which
			// is how a run is spelled.
			for to in at..at + size {
				out[to] = out[to - back];
			}
		}
		at += size;
	}
}

/// Every block: how much was written, with `bits.at` after the last.
fn NAME_blocks(bits: &mut CAMELBits<'_>, out: &mut [u8]) -> Result<usize> {
	let mut codes = CAMELCodes {
		length: CAMELCode::new(), distance: CAMELCode::new(), fixed: false };
	let mut at = 0;
	loop {
		let last = bits.take(1)?;
		at = match bits.take(2)? {
			0 => NAME_stored(bits, out, at)?,
			1 => {
				codes.set_fixed()?;
				NAME_coded(bits, &codes, out, at)?
			}
			2 => {
				codes.set_dynamic(bits)?;
				NAME_coded(bits, &codes, out, at)?
			}
			_ => return Err(situ_rt::Error::Constraint),
		};
		if last == 1 {
			bits.at -= bits.have as usize / 8;
			return Ok(at);
		}
	}
}
"""

_RAW = r"""

/// Decode `input` into `out`, and how many bytes that gave: `Bounds` where
/// `out` is short of them, `Constraint` where the stream is malformed or
/// does not fill `input`.
pub fn NAME_decode(input: &[u8], out: &mut [u8]) -> Result<usize> {
	let mut bits = CAMELBits { input, at: 0, hold: 0, have: 0 };
	let wrote = NAME_blocks(&mut bits, out)?;
	if bits.at != input.len() {
		return Err(situ_rt::Error::Constraint); // bytes after the stream
	}
	Ok(wrote)
}
"""

_ZLIB = r"""

/// Decode `input` into `out`, and how many bytes that gave: `Bounds` where
/// `out` is short of them, `Constraint` where the stream is malformed or
/// does not fill `input`. RFC 1950: two bytes of header, the stream, and the
/// Adler-32 of what it decodes to; a preset dictionary is refused.
pub fn NAME_decode(input: &[u8], out: &mut [u8]) -> Result<usize> {
	let &[cmf, flags, ..] = input else {
		return Err(situ_rt::Error::Constraint);
	};
	if cmf & 15 != 8 || cmf >> 4 > 7 || flags & 0x20 != 0
		|| u16::from_be_bytes([cmf, flags]) % 31 != 0 {
		return Err(situ_rt::Error::Constraint);
	}
	let mut bits = CAMELBits { input, at: 2, hold: 0, have: 0 };
	let wrote = NAME_blocks(&mut bits, out)?;
	let (mut low, mut high) = (1u32, 0u32);
	// 5552 bytes is as far as the sums go before they need reducing
	// (RFC 1950, section 8.2).
	for part in out[..wrote].chunks(5552) {
		for &byte in part {
			low += u32::from(byte);
			high += low;
		}
		low %= 65521;
		high %= 65521;
	}
	if input[bits.at..] != ((high << 16) | low).to_be_bytes() {
		return Err(situ_rt::Error::Constraint);
	}
	Ok(wrote)
}
"""

_LZ4 = r"""
/// The rest of a count whose four bits were all ones.
fn NAME_count(input: &[u8], from: &mut usize, start: u8) -> Result<usize> {
	let mut size = usize::from(start);
	if size < 15 {
		return Ok(size);
	}
	loop {
		let more = *input.get(*from).ok_or(situ_rt::Error::Constraint)?;
		*from += 1;
		size = size.checked_add(usize::from(more))
			.ok_or(situ_rt::Error::Bounds)?;
		if more != 255 {
			return Ok(size);
		}
	}
}

/// Decode `input` into `out`, and how many bytes that gave: `Bounds` where
/// `out` is short of them, `Constraint` where the block is malformed.
///
/// LZ4's block format: a token of two counts, literals, and a copy from at
/// most 64 KB back; the last sequence is literals alone. Not the frame around
/// it, which is a layout and a schema's to describe.
pub fn NAME_decode(input: &[u8], out: &mut [u8]) -> Result<usize> {
	let (mut from, mut at) = (0usize, 0usize);
	let mut least = 0usize; // what the copies so far let it end at
	loop {
		let token = *input.get(from).ok_or(situ_rt::Error::Constraint)?;
		from += 1;
		let size = NAME_count(input, &mut from, token >> 4)?;
		if size > input.len().saturating_sub(from) {
			return Err(situ_rt::Error::Constraint);
		}
		if size > out.len().saturating_sub(at) {
			return Err(situ_rt::Error::Bounds);
		}
		out[at..at + size].copy_from_slice(&input[from..from + size]);
		from += size;
		at += size;
		if from == input.len() {
			return if at < least {
				Err(situ_rt::Error::Constraint)
			} else {
				Ok(at)
			};
		}
		let &[low, high, ..] = &input[from..] else {
			return Err(situ_rt::Error::Constraint);
		};
		from += 2;
		let back = usize::from(u16::from_le_bytes([low, high]));
		if back == 0 || back > at {
			return Err(situ_rt::Error::Constraint);
		}
		let size = NAME_count(input, &mut from, token & 15)?
			.checked_add(4).ok_or(situ_rt::Error::Bounds)?;
		if size > out.len().saturating_sub(at) {
			return Err(situ_rt::Error::Bounds);
		}
		for to in at..at + size {
			out[to] = out[to - back];
		}
		// The format's two end rules: no copy starts in the last twelve
		// bytes, and the last five are literals.
		least = at.saturating_add(size.max(7)).saturating_add(5);
		at += size;
	}
}
"""

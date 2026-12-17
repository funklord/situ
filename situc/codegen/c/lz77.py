"""The C a `lz77` kernel generates: deflate, zlib and LZ4's block (26.1532).

A decoder and no encoder, on the tier-1 ABI (13.2a) rather than the other
derived kernels' `(in, count, out) -> count`: what it produces says nothing
of what it was given, so it has to be handed its room and to be able to
refuse. The window is the caller's output buffer and the code tables are
fixed arrays on the stack, so nothing is allocated.

Strict where RFC 1951 and zlib are: an over-subscribed code, an incomplete
one (but for the single distance code the RFC allows), a block with no end
symbol, a distance before the first byte. And one thing more than zlib asks:
the stream has to fill its region. Bytes after it are bytes no reader looks
at, which is where a second message hides.
"""
from __future__ import annotations

from situc import ast
from situc.codegen.c.names import ident

#: Length and distance codes, RFC 1951 section 3.2.5.
LENGTH_BASE = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35,
               43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258)
LENGTH_EXTRA = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
                4, 4, 4, 4, 5, 5, 5, 5, 0)
DISTANCE_BASE = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                 8193, 12289, 16385, 24577)
DISTANCE_EXTRA = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
                  9, 9, 10, 10, 11, 11, 12, 12, 13, 13)
#: The order a dynamic block states its code-length lengths in, 3.2.7.
LENGTH_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1,
                15)


def rows(values: tuple[int, ...], pad: str = "\t") -> list[str]:
	"""Twelve numbers to a line, with a trailing comma each."""
	return [pad + " ".join(f"{one}," for one in values[at:at + 12])
	        for at in range(0, len(values), 12)]


def code_of(decl: ast.CodecDecl) -> str:
	named = decl.kernel.argument("code") if decl.kernel is not None else None
	return getattr(named, "name", "")


def prototype(decl: ast.CodecDecl, prefix: str) -> str:
	return (f"situ_err_t {ident(prefix, decl.name, 'decode')}"
	        "(const uint8_t *in, uint32_t in_len,\n"
	        "\t\tuint8_t *out, uint32_t out_cap, uint32_t *out_len)")


def generate(decl: ast.CodecDecl, prefix: str) -> list[str]:
	code = code_of(decl)
	if code == "lz4_block":
		return _lz4_block(decl, prefix)
	name = ident(prefix, decl.name)
	text = _INFLATE.replace("NAME", name).replace("MACRO", name.upper())
	for mark, values in (("LBASE", LENGTH_BASE), ("LEXTRA", LENGTH_EXTRA),
	                     ("DBASE", DISTANCE_BASE), ("DEXTRA", DISTANCE_EXTRA),
	                     ("ORDER", LENGTH_ORDER)):
		text = text.replace(f"\t@{mark}", "\n".join(rows(values)))
	return ["", *text.strip("\n").split("\n"), "",
	        *(_ZLIB if code == "zlib" else _RAW)
	        .replace("NAME", name).replace("PROTOTYPE", prototype(decl, prefix))
	        .strip("\n").split("\n")]


_INFLATE = r"""
/* RFC 1951's deflate, decoded into the caller's buffer, which is also its
 * window. About 2.5 KB of stack for the code tables and nothing else. */
typedef struct {
	const uint8_t *in;
	uint32_t       len;
	uint32_t       at;
	uint32_t       hold;	/* bits read and not used, the next lowest */
	uint32_t       have;
} NAME_bits_t;

/* A canonical Huffman code: how many codes have each length, the symbols in
 * code order, and the short codes looked up whole -- the symbol above four
 * bits of length, 0 where the code is longer or is none. */
typedef struct {
	uint16_t  count[16];
	uint16_t *symbol;
	uint16_t *fast;
	uint32_t  fast_bits;
} NAME_code_t;

typedef struct {
	NAME_code_t length;
	NAME_code_t distance;
	uint16_t length_symbol[288];
	uint16_t length_fast[512];
	uint16_t distance_symbol[32];
	uint16_t distance_fast[128];
	int      fixed;		/* the tables above are the fixed ones */
} NAME_codes_t;

static void NAME_refill(NAME_bits_t *bits)
{
	while (bits->have <= 24u && bits->at < bits->len) {
		bits->hold |= (uint32_t)bits->in[bits->at] << bits->have;
		bits->at++;
		bits->have += 8u;
	}
}

/* `count` bits, at most 16. Past the input is -1. */
static int32_t NAME_take(NAME_bits_t *bits, uint32_t count)
{
	uint32_t value;

	NAME_refill(bits);
	if (bits->have < count) {
		return -1;
	}
	value = bits->hold & ((1u << count) - 1u);
	bits->hold >>= count;
	bits->have -= count;
	return (int32_t)value;
}

/* The next symbol, or -1: past the input, or bits that are no code. */
static int32_t NAME_symbol(NAME_bits_t *bits, const NAME_code_t *code)
{
	uint32_t entry;
	uint32_t value = 0u;
	uint32_t first = 0u;
	uint32_t index = 0u;
	uint32_t size;

	NAME_refill(bits);
	entry = code->fast[bits->hold & ((1u << code->fast_bits) - 1u)];
	if (entry != 0u) {
		size = entry & 15u;
		if (size > bits->have) {
			return -1;
		}
		bits->hold >>= size;
		bits->have -= size;
		return (int32_t)(entry >> 4);
	}
	for (size = 1u; size <= 15u && size <= bits->have; size++) {
		const uint32_t count = code->count[size];

		value |= (bits->hold >> (size - 1u)) & 1u;
		if (value < first + count) {
			bits->hold >>= size;
			bits->have -= size;
			return (int32_t)code->symbol[index + (value - first)];
		}
		index += count;
		first = (first + count) << 1;
		value <<= 1;
	}
	return -1;
}

/* Build a code from its lengths. Over-subscribed is refused, and so is an
 * incomplete one unless it is one code of one bit, or none, where `partial`
 * admits that: using what it lacks is refused by `_symbol`. */
static int NAME_build(NAME_code_t *code, const uint8_t *lengths,
		uint32_t many, int partial)
{
	uint32_t offset[16];
	uint32_t next[16];
	uint32_t size;
	uint32_t one;
	uint32_t longest = 0u;
	int32_t  left = 1;

	for (size = 0u; size <= 15u; size++) {
		code->count[size] = 0u;
	}
	for (one = 0u; one < many; one++) {
		code->count[lengths[one]]++;
	}
	code->count[0] = 0u;
	offset[0] = 0u;
	next[0] = 0u;
	for (size = 1u; size <= 15u; size++) {
		left = left * 2 - (int32_t)code->count[size];
		if (left < 0) {
			return 0;
		}
		if (code->count[size] != 0u) {
			longest = size;
		}
		offset[size] = offset[size - 1u] + code->count[size - 1u];
		next[size] = (next[size - 1u] + code->count[size - 1u]) << 1;
	}
	if (left > 0 && (!partial || longest > 1u)) {
		return 0;
	}
	for (one = 0u; one < (1u << code->fast_bits); one++) {
		code->fast[one] = 0u;
	}
	for (one = 0u; one < many; one++) {
		uint32_t value;
		uint32_t turned = 0u;
		uint32_t bit;

		size = lengths[one];
		if (size == 0u) {
			continue;
		}
		code->symbol[offset[size]++] = (uint16_t)one;
		value = next[size]++;
		if (size > code->fast_bits) {
			continue;
		}
		/* Codes arrive most significant bit first, and everything else
		 * least: turned round, the code is the low bits of `hold`. */
		for (bit = 0u; bit < size; bit++) {
			turned |= ((value >> bit) & 1u) << (size - 1u - bit);
		}
		for (; turned < (1u << code->fast_bits); turned += 1u << size) {
			code->fast[turned] = (uint16_t)((one << 4) | size);
		}
	}
	return 1;
}

static void NAME_fixed(NAME_codes_t *codes)
{
	uint8_t  lengths[288];
	uint32_t one;

	if (codes->fixed) {
		return;		/* a stream of empty fixed blocks builds them once */
	}
	for (one = 0u; one < 288u; one++) {
		lengths[one] = (uint8_t)(one < 144u ? 8u : one < 256u ? 9u
		                         : one < 280u ? 7u : 8u);
	}
	(void)NAME_build(&codes->length, lengths, 288u, 0);
	for (one = 0u; one < 32u; one++) {
		lengths[one] = 5u;
	}
	(void)NAME_build(&codes->distance, lengths, 32u, 0);
	codes->fixed = 1;
}

static int NAME_dynamic(NAME_bits_t *bits, NAME_codes_t *codes)
{
	static const uint8_t order[19] = {
	@ORDER
	};
	uint8_t  lengths[320];
	int32_t  literals;
	int32_t  distances;
	int32_t  stated;
	uint32_t many;
	uint32_t one;

	literals  = NAME_take(bits, 5u);
	distances = NAME_take(bits, 5u);
	stated    = NAME_take(bits, 4u);
	if (literals < 0 || distances < 0 || stated < 0
	    || literals > 29 || distances > 29) {
		return 0;
	}
	literals += 257;
	distances += 1;
	stated += 4;
	for (one = 0u; one < 19u; one++) {
		lengths[one] = 0u;
	}
	for (one = 0u; one < (uint32_t)stated; one++) {
		const int32_t size = NAME_take(bits, 3u);

		if (size < 0) {
			return 0;
		}
		lengths[order[one]] = (uint8_t)size;
	}
	/* The lengths' own code, in the tables the block's will replace. */
	codes->fixed = 0;
	if (!NAME_build(&codes->length, lengths, 19u, 0)) {
		return 0;
	}
	many = (uint32_t)(literals + distances);
	one = 0u;
	while (one < many) {
		const int32_t symbol = NAME_symbol(bits, &codes->length);
		uint8_t size = 0u;
		int32_t repeat;

		if (symbol < 0) {
			return 0;
		}
		if (symbol < 16) {
			lengths[one++] = (uint8_t)symbol;
			continue;
		}
		if (symbol == 16) {
			if (one == 0u) {
				return 0;
			}
			size = lengths[one - 1u];
			repeat = NAME_take(bits, 2u);
		} else {
			repeat = NAME_take(bits, symbol == 17 ? 3u : 7u);
		}
		if (repeat < 0) {
			return 0;
		}
		repeat += symbol == 18 ? 11 : 3;
		if ((uint32_t)repeat > many - one) {
			return 0;
		}
		for (; repeat > 0; repeat--) {
			lengths[one++] = size;
		}
	}
	/* A block that cannot end is none. */
	return lengths[256] != 0u
	       && NAME_build(&codes->length, lengths, (uint32_t)literals, 1)
	       && NAME_build(&codes->distance, lengths + literals,
	                     (uint32_t)distances, 1);
}

static situ_err_t NAME_stored(NAME_bits_t *bits, uint8_t *out,
		uint32_t cap, uint32_t *wrote)
{
	uint32_t at = *wrote;
	uint32_t size;
	uint32_t check;

	/* To the byte the block starts at, with whole bytes given back. */
	bits->at  -= bits->have / 8u;
	bits->hold = 0u;
	bits->have = 0u;
	if (bits->len - bits->at < 4u) {
		return SITU_ERR_CONSTRAINT;
	}
	size  = (uint32_t)bits->in[bits->at]
	        | (uint32_t)bits->in[bits->at + 1u] << 8;
	check = (uint32_t)bits->in[bits->at + 2u]
	        | (uint32_t)bits->in[bits->at + 3u] << 8;
	bits->at += 4u;
	if ((size ^ check) != 0xFFFFu || size > bits->len - bits->at) {
		return SITU_ERR_CONSTRAINT;
	}
	if (size > cap - at) {
		return SITU_ERR_BOUNDS;
	}
	for (*wrote = at + size; at < *wrote; at++) {
		out[at] = bits->in[bits->at++];
	}
	return SITU_OK;
}

static situ_err_t NAME_coded(NAME_bits_t *bits,
		const NAME_codes_t *codes, uint8_t *out, uint32_t cap,
		uint32_t *wrote)
{
	static const uint16_t length_base[29] = {
	@LBASE
	};
	static const uint8_t length_extra[29] = {
	@LEXTRA
	};
	static const uint16_t distance_base[30] = {
	@DBASE
	};
	static const uint8_t distance_extra[30] = {
	@DEXTRA
	};
	uint32_t at = *wrote;

	for (;;) {
		int32_t  symbol = NAME_symbol(bits, &codes->length);
		int32_t  extra;
		uint32_t size;
		uint32_t back;

		if (symbol < 0) {
			return SITU_ERR_CONSTRAINT;
		}
		if (symbol < 256) {
			if (at == cap) {
				return SITU_ERR_BOUNDS;
			}
			out[at++] = (uint8_t)symbol;
			continue;
		}
		if (symbol == 256) {
			*wrote = at;
			return SITU_OK;
		}
		symbol -= 257;
		if (symbol > 28) {
			return SITU_ERR_CONSTRAINT;
		}
		extra = NAME_take(bits, length_extra[symbol]);
		if (extra < 0) {
			return SITU_ERR_CONSTRAINT;
		}
		size = length_base[symbol] + (uint32_t)extra;
		symbol = NAME_symbol(bits, &codes->distance);
		if (symbol < 0 || symbol > 29) {
			return SITU_ERR_CONSTRAINT;
		}
		extra = NAME_take(bits, distance_extra[symbol]);
		if (extra < 0) {
			return SITU_ERR_CONSTRAINT;
		}
		back = distance_base[symbol] + (uint32_t)extra;
		if (back > at) {
			return SITU_ERR_CONSTRAINT;	/* before the first byte */
		}
		if (size > cap - at) {
			return SITU_ERR_BOUNDS;
		}
		/* Byte by byte: a copy may read what it has just written, which
		 * is how a run is spelled. */
		for (; size > 0u; size--) {
			out[at] = out[at - back];
			at++;
		}
	}
}

/* Every block, and `bits->at` left at the byte after the last. */
static situ_err_t NAME_blocks(NAME_bits_t *bits, uint8_t *out,
		uint32_t cap, uint32_t *wrote)
{
	NAME_codes_t codes;
	int32_t last;

	codes.length.symbol      = codes.length_symbol;
	codes.length.fast        = codes.length_fast;
	codes.length.fast_bits   = 9u;
	codes.distance.symbol    = codes.distance_symbol;
	codes.distance.fast      = codes.distance_fast;
	codes.distance.fast_bits = 7u;
	codes.fixed              = 0;
	do {
		situ_err_t err;
		int32_t    kind;

		last = NAME_take(bits, 1u);
		kind = NAME_take(bits, 2u);
		if (last < 0 || kind < 0 || kind == 3) {
			return SITU_ERR_CONSTRAINT;
		}
		if (kind == 0) {
			err = NAME_stored(bits, out, cap, wrote);
		} else {
			if (kind == 1) {
				NAME_fixed(&codes);
			} else if (!NAME_dynamic(bits, &codes)) {
				return SITU_ERR_CONSTRAINT;
			}
			err = NAME_coded(bits, &codes, out, cap, wrote);
		}
		if (err != SITU_OK) {
			return err;
		}
	} while (last == 0);
	bits->at -= bits->have / 8u;
	return SITU_OK;
}
"""

_RAW = r"""
PROTOTYPE
{
	NAME_bits_t bits = {in, in_len, 0u, 0u, 0u};
	uint32_t    wrote = 0u;
	situ_err_t  err;

	if (out_len == NULL || (in == NULL && in_len != 0u)
	    || (out == NULL && out_cap != 0u)) {
		return SITU_ERR_BOUNDS;
	}
	*out_len = 0u;
	err = NAME_blocks(&bits, out, out_cap, &wrote);
	if (err != SITU_OK) {
		return err;
	}
	if (bits.at != in_len) {
		return SITU_ERR_CONSTRAINT;	/* bytes after the stream */
	}
	*out_len = wrote;
	return SITU_OK;
}
"""

_ZLIB = r"""
/* RFC 1950: two bytes of header, the stream, and the Adler-32 of what it
 * decodes to. A preset dictionary is refused, as nothing here names one. */
PROTOTYPE
{
	NAME_bits_t bits = {in, in_len, 2u, 0u, 0u};
	uint32_t    wrote = 0u;
	uint32_t    low = 1u;
	uint32_t    high = 0u;
	uint32_t    at = 0u;
	situ_err_t  err;

	if (out_len == NULL || (in == NULL && in_len != 0u)
	    || (out == NULL && out_cap != 0u)) {
		return SITU_ERR_BOUNDS;
	}
	*out_len = 0u;
	if (in_len < 2u || (in[0] & 0x0Fu) != 8u || (in[0] >> 4) > 7u
	    || (in[1] & 0x20u) != 0u
	    || (((uint32_t)in[0] << 8) | in[1]) % 31u != 0u) {
		return SITU_ERR_CONSTRAINT;
	}
	err = NAME_blocks(&bits, out, out_cap, &wrote);
	if (err != SITU_OK) {
		return err;
	}
	if (in_len - bits.at != 4u) {
		return SITU_ERR_CONSTRAINT;
	}
	while (at < wrote) {
		/* 5552 bytes is as far as the sums go before they need reducing
		 * (RFC 1950, section 8.2). */
		uint32_t stop = wrote - at > 5552u ? at + 5552u : wrote;

		for (; at < stop; at++) {
			low  += out[at];
			high += low;
		}
		low  %= 65521u;
		high %= 65521u;
	}
	if (in[bits.at] != (uint8_t)(high >> 8)
	    || in[bits.at + 1u] != (uint8_t)high
	    || in[bits.at + 2u] != (uint8_t)(low >> 8)
	    || in[bits.at + 3u] != (uint8_t)low) {
		return SITU_ERR_CONSTRAINT;
	}
	*out_len = wrote;
	return SITU_OK;
}
"""

_LZ4 = r"""
/* LZ4's block format: a token of two counts, literals, and a copy from at
 * most 64 KB back; the last sequence is literals alone. Not the frame around
 * it, which is a layout and a schema's to describe. The window is the
 * caller's output buffer, and there are no tables. */
PROTOTYPE
{
	uint32_t from = 0u;
	uint32_t at = 0u;
	uint32_t least = 0u;	/* what the copies so far let it end at */

	if (out_len == NULL || (in == NULL && in_len != 0u)
	    || (out == NULL && out_cap != 0u)) {
		return SITU_ERR_BOUNDS;
	}
	*out_len = 0u;
	for (;;) {
		uint32_t token;
		uint32_t size;
		uint32_t back;
		uint32_t more;

		if (from == in_len) {
			return SITU_ERR_CONSTRAINT;	/* it ends in literals */
		}
		token = in[from++];
		size  = token >> 4;
		if (size == 15u) {
			do {
				if (from == in_len) {
					return SITU_ERR_CONSTRAINT;
				}
				more = in[from++];
				if (more > UINT32_MAX - size) {
					return SITU_ERR_BOUNDS;
				}
				size += more;
			} while (more == 255u);
		}
		if (size > in_len - from) {
			return SITU_ERR_CONSTRAINT;
		}
		if (size > out_cap - at) {
			return SITU_ERR_BOUNDS;
		}
		for (; size > 0u; size--) {
			out[at++] = in[from++];
		}
		if (from == in_len) {
			if (at < least) {
				return SITU_ERR_CONSTRAINT;
			}
			*out_len = at;
			return SITU_OK;
		}
		if (in_len - from < 2u) {
			return SITU_ERR_CONSTRAINT;
		}
		back = (uint32_t)in[from] | (uint32_t)in[from + 1u] << 8;
		from += 2u;
		if (back == 0u || back > at) {
			return SITU_ERR_CONSTRAINT;
		}
		size = token & 15u;
		if (size == 15u) {
			do {
				if (from == in_len) {
					return SITU_ERR_CONSTRAINT;
				}
				more = in[from++];
				if (more > UINT32_MAX - 4u - size) {
					return SITU_ERR_BOUNDS;
				}
				size += more;
			} while (more == 255u);
		}
		size += 4u;
		if (size > out_cap - at) {
			return SITU_ERR_BOUNDS;
		}
		/* The format's two end rules: no copy starts in the last twelve
		 * bytes, and the last five are literals. */
		least = size > 7u ? size : 7u;
		least = least > UINT32_MAX - 5u - at ? UINT32_MAX : at + least + 5u;
		for (; size > 0u; size--) {
			out[at] = out[at - back];
			at++;
		}
	}
}
"""


def _lz4_block(decl: ast.CodecDecl, prefix: str) -> list[str]:
	return ["", *_LZ4.replace("PROTOTYPE", prototype(decl, prefix))
	        .strip("\n").split("\n")]

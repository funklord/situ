"""What other languages call a thing, and what situ writes for it (26.2120).

A refusal names what was wrong with what was written. Somebody who has just
come from C, Kaitai Struct or a specification's own notation has written what
is right there, and needs what is right here. Each proposal is compiled by
`test_a_refusal_proposes_what_situ_takes`.
"""

from __future__ import annotations

import re

#: A type by name, where the name alone says which.
TYPES = {
	"byte":     "a byte is `u8`",
	"char":     "a byte of text is `u8`: `u8 name[16] [encoding = ascii];`",
	"float":    "a floating-point number is `f32` or `f64`",
	"double":   "a floating-point number is `f32` or `f64`",
	"half":     "a floating-point number is `f32` or `f64`",
	**{name: "a number's width is in its name: `u32`, or `i32` with a sign"
	   for name in ("int", "unsigned", "signed", "short", "long", "uint",
	                "size_t", "usize", "integer")},
	**{name: "text is bytes of a stated length, `u8 name[n] [encoding = utf8];`, "
	         "or up to what ends it, `u8 name[] until '\\0';`"
	   for name in ("string", "str", "cstring", "strz", "text", "cstr")},
	**{name: "a run of bytes is `u8 data[n];`, and what is left of the "
	         "message `u8 data[remaining];`"
	   for name in ("bytes", "blob", "buffer", "octets", "raw", "data")},
	**{name: "a number of varying length is declared: `varint_type number { "
	         "encoding = leb128; max_bits = 64; }` and then `number n;`"
	   for name in ("varint", "leb128", "uleb128", "sleb128", "vlq", "vint",
	                "uvarint", "varuint")},
}

_WIDTH = re.compile(r"(u|s|i)?(?:int)?(\d+)(?:_?t)?", re.IGNORECASE)
_ORDER = re.compile(r"(?:(le|be)_?)?(u|s|i)?(?:int)?(\d+)_?(le|be)?(?:_?t)?",
                    re.IGNORECASE)


def type_note(name: str) -> str | None:
	"""What situ calls the type `name`, where somebody meant one of its own."""
	if name.lower() in TYPES:
		return TYPES[name.lower()]
	found = _WIDTH.fullmatch(name)
	if found is not None and 1 <= int(found[2]) <= 64:
		letter = "u" if (found[1] or "u").lower() == "u" else "i"
		if name.lower().startswith("int"):
			letter = "i"
		return f"situ calls it `{letter}{int(found[2])}`"
	found = _ORDER.fullmatch(name)
	if found is not None and (found[1] or found[4]) and 1 <= int(found[3]) <= 64:
		letter = "u" if (found[2] or "u").lower() == "u" else "i"
		order  = "little" if (found[1] or found[4]).lower() == "le" else "big"
		return (f"`{letter}{int(found[3])} n [endian = {order}];` is one in that "
		        f"order, and `endian {order};` says it of the file")
	return None


#: A declaration by another language's word for it.
DECLARATIONS = {
	**{name: "what has members is a struct: `struct header { u8 a; }`"
	   for name in ("packet", "message", "record", "class", "type", "typedef",
	                "union", "frame", "seq", "types")},
	"include": "another file is `import \"other.situ\";`",
	"define":  "a number with a name is `const limit = 3;`",
	**{name: "a rule is `when s.n > 3 refuse too_many \"at most three\";`"
	   for name in ("rule", "check", "constraint", "validate", "refuse", "if")},
}

#: A word or a sign found where a member's declaration should have ended.
AFTER_A_MEMBER = {
	"=":  "a member holds what the message says: `[must_eq = 7]` refuses "
	      "another value, and `preamble u8[4] = \"RIFF\";` is bytes to begin with",
	"==": "`[must_eq = 7]` behind the name refuses another value",
	",":  "each member is a declaration of its own: `u8 a; u8 b;`",
	":":  "a number of four bits is a type of its own: `u4 high; u4 low;`",
	"(":  "what a struct is handed stands with its type, each by its name: "
	      "`t(n = length) m;`",
	"covers": "a checksum says so in front: `checksum u8 sum[4] covers(body) "
	          "is crc32;`, with `import std \"std/kernels.situ\";` for its "
	          "codec",
	**{name: f"a text's encoding is `[encoding = {name}]`"
	   for name in ("ascii", "utf8", "latin1")},
	"if": "a member that is not always there is an arm: `variant x switch "
	      "(flag) { case 0: nothing none; default: u8 there; }`, with "
	      "`struct nothing { }`",
}

#: What stands where a `when` says what follows from its condition.
_JOINED = "conditions are joined by `&&` and `||`: `s.n > 3 && s.n < 9`"
AFTER_A_CONDITION = {
	"=":    "equal is `==`: `when s.n == 3 refuse three \"not three\";`",
	"and":  _JOINED,
	"or":   _JOINED,
	"in":   "one of several is `s.n == 1 || s.n == 2`",
	",":    "what follows stands right behind the condition: `when s.n > 3 "
	        "refuse too_many \"at most three\";`",
	"then": "what follows stands right behind the condition: `when s.n > 3 "
	        "refuse too_many \"at most three\";`",
}

#: What ends a message, asked for by name behind `until`.
ENDS = ("eof", "end", "eos", "EOF", "END", "remaining")

#: An attribute by another name.
_RANGE = ("a range is `[min = 1, max = 4]`, and a list of values an enum: "
          "`enum kind : u8 { a = 1, b = 7 }`, which refuses another")
ATTRIBUTES = {
	**{name: _RANGE for name in ("range", "in", "one_of", "oneof", "values",
	                             "valid", "enum", "any_of")},
	**{name: "a value that is always the same is `[must_eq = 7]`"
	   for name in ("eq", "equals", "const", "fixed", "value", "is", "magic",
	                "contents", "equal")},
	**{name: f"a text's encoding is `[encoding = {name}]`"
	   for name in ("ascii", "utf8", "utf16le", "utf16be", "latin1")},
	**{name: "a byte order is `[endian = little]` or `[endian = big]`"
	   for name in ("le", "be", "little", "big", "byte_order")},
	**{name: "a checksum is a member that says what it covers: "
	         "`checksum u8 sum[4] covers(body) is crc32;`, with `import std "
	         "\"std/kernels.situ\";` for its codec"
	   for name in ("checksum", "crc", "crc32", "crc16")},
}

_ORDER_OF = {
	**{name: "the byte order of a file's numbers is `endian big;`, which is "
	         "what a network's is, or `endian little;`"
	   for name in ("network", "net", "be", "BE", "be16", "msb", "msb_first")},
	**{name: "the byte order of a file's numbers is `endian little;` or "
	         "`endian big;`"
	   for name in ("le", "LE", "host", "lsb", "lsb_first")},
}

#: The word a directive was given, by the directive.
DIRECTIVES = {
	"endian": _ORDER_OF,
	"bit_order": {
		**{name: "`bit_order msb_first;` has a byte's first bit be its "
		         "highest, as the pictures of an RFC do"
		   for name in ("msb", "big", "MSB", "high", "be")},
		**{name: "`bit_order lsb_first;` has a byte's first bit be its lowest"
		   for name in ("lsb", "little", "LSB", "low", "le")},
	},
	"target": {
		**{name: "a message that arrives whole in memory is `target buffer;`"
		   for name in ("network", "packet", "memory", "stream", "wire",
		                "socket", "message", "net")},
		**{name: "a device's registers are `target mmio;`"
		   for name in ("device", "register", "registers", "hardware", "io")},
	},
}

#: A function another language has.
FUNCTIONS = {
	**{name: "how many bytes a member takes is `size(m)`, and how many "
	         "elements a run has `count(m)`"
	   for name in ("sizeof", "len", "length", "strlen", "bytes", "lengthof")},
	"offsetof": "where a member stands is `offset(m)`",
	"abs":      "the greater of a number and its negative is `max(n, -n)`",
	**{name: "a number rounded up to a multiple is `align_up(n, 4)`"
	   for name in ("align", "round_up", "ALIGN", "roundup", "ceil", "pad")},
	**{name: "how many of a number's bits are set is `popcount(n)`"
	   for name in ("bitcount", "count_ones", "popcnt")},
}

#: Brackets with one word in them are a run's length, and some are written
#: as an attribute: `u16 n [little];`.
IN_BRACKETS = {
	**{name: ATTRIBUTES[name] for name in (
		"ascii", "utf8", "utf16le", "utf16be", "latin1", "le", "be",
		"little", "big")},
	"optional": AFTER_A_MEMBER["if"],
}

#: A statement where a member belongs, by its first word.
IN_A_STRUCT = {
	"if":     AFTER_A_MEMBER["if"],
	"switch": "what a number chooses is a member with a name: `variant body "
	          "switch (kind) { case 1: u8 a; default: error; }`",
	"match":  "what a number chooses is a member with a name: `variant body "
	          "switch (kind) { case 1: u8 a; default: error; }`",
	"union":  "bytes read in one of several ways are a `variant`, and what "
	          "chooses is read before it: `variant body switch (kind) { "
	          "case 1: u8 a; default: error; }`",
	"struct": "a struct is declared by itself and held by its name: `struct "
	          "point { u8 x; }` and then `point p;`",
	"optional": AFTER_A_MEMBER["if"],
	"assert": "a rule stands outside the struct: `when s.n <= 3 refuse "
	          "too_few \"at least four\";`, and one number's bound on it: "
	          "`u8 n [min = 4];`",
}
for _word in ("repeat", "loop", "foreach"):
	IN_A_STRUCT[_word] = (
		"members that repeat are a struct, and a run of it: `struct entry "
		"{ u8 key; }` and then `entry all[n];`")
for _word in ("align", "pad", "skip", "padding"):
	IN_A_STRUCT[_word] = (
		"zeros up to the next multiple of four are `pad_to(4);`, and three "
		"bytes nobody reads `reserved u8[3];`")
IN_A_STRUCT["require"] = IN_A_STRUCT["assert"]

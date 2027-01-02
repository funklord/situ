"""What reads each varint encoding in PicoLisp (26.1505).

A reader answers `(Value . Bytes)`, or NIL where the bytes are cut short or
are no number of that encoding -- the Python runtime's `varint_*_get`, whose
every refusal is one here -- and `:len` answers how few bytes the value needs,
which a `minimal` type holds its encoding to. Integers have no width in
PicoLisp, so a value past 64 bits is cut or refused as the others do it, by
name. A file carries only what its schema reads.
"""
from __future__ import annotations

from situc import ast

MASK = (1 << 64) - 1

#: A marked integer's table, as the runtimes have it: `(direct, first, widths,
#: big, mask)`.
MARKED = {
	ast.VarintEncoding.DER: (128, 129, (1, 2, 3, 4, 5, 6, 7, 8), True, 255),
	ast.VarintEncoding.COMPACTSIZE: (253, 253, (2, 4, 8), False, 255),
	ast.VarintEncoding.LENENC: (251, 252, (2, 3, 8), False, 255),
	ast.VarintEncoding.CBOR: (24, 24, (1, 2, 4, 8), True, 31),
	ast.VarintEncoding.WEBSOCKET: (126, 126, (2, 8), True, 127),
}

GROUPS = """\
# How many groups of seven bits V needs, at least one.
(de {p}_groups (V)
	(let N 1
		(while (>= V 128)
			(setq V (>> 7 V))
			(inc 'N) )
		N ) )
"""

#: By family, what it is made of: each `{p}_vi_<family>` and its `:len`.
TEXT = {
	"marked": """\
# A first byte under DIRECT is the value, and marker FIRST + i says WIDTHS[i]
# bytes hold it; bits above MASK are another field's.
(de {p}_vi_marked (Msg At Max Direct First Widths Big Mask)
	(let B (car (nth Msg (inc At)))
		(when B
			(setq B (& Mask B))
			(if (< B Direct)
				(cons B 1)
				(let N (and (>= B First) (get Widths (inc (- B First))))
					(when (and N (<= (inc N) Max) (>= (- (length Msg) At 1) N))
						(cons
							(if Big
								({p}_read_be Msg (inc At) N)
								({p}_read_le Msg (inc At) N) )
							(inc N) ) ) ) ) ) ) )
(de {p}_vi_marked:len (V Max Direct First Widths Big Mask)
	(if (< V Direct)
		1
		(inc (or (find '((N) (< V (>> (* -8 N) 1))) Widths) -1)) ) )
""",
	"leb": """\
(de {p}_vi_leb (Msg At Max)
	(let (L (nth Msg (inc At))  Acc 0  Shift 0  I 0  R NIL)
		(while (and L (< I Max) (not R))
			(let B (pop 'L)
				(when (< Shift 64)
					(setq Acc (& {mask} (| Acc (>> (- Shift) (& 127 B))))) )
				(inc 'Shift 7)
				(inc 'I)
				(unless (bit? 128 B)
					(setq R (cons Acc I)) ) ) )
		R ) )
(de {p}_vi_leb:len (V Max)
	({p}_groups V) )
""",
	"sleb": """\
# Signed: bit six of the last group is the sign. The value itself.
(de {p}_vi_sleb (Msg At Max)
	(let (L (nth Msg (inc At))  Acc 0  I 0  R NIL  Bad NIL)
		(while (and L (< I Max) (not R) (not Bad))
			(let (B (pop 'L)  G (& 127 B)  Shift (* 7 I))
				(if (or (>= Shift 64) (and (= 63 Shift) (not (member G '(0 127)))))
					(on Bad)
					(setq Acc (| Acc (>> (- Shift) G)))
					(inc 'I)
					(unless (bit? 128 B)
						(let W (min 64 (* 7 I))
							(setq Acc (& Acc (dec (>> (- W) 1))))
							(when (bit? 64 B)
								(dec 'Acc (>> (- W) 1)) )
							(setq R (cons Acc I)) ) ) ) ) )
		R ) )
(de {p}_vi_sleb:len (V Max)
	(let N 1
		(and (lt0 V) (setq V (- -1 V)))
		(while (>= V 64)
			(setq V (>> 7 V))
			(inc 'N) )
		N ) )
""",
	"be": """\
# High group first; where TERM is eight the last byte allowed is read whole.
(de {p}_vi_be (Msg At Max Term)
	(let (L (nth Msg (inc At))  Acc 0  I 0  R NIL)
		(while (and L (< I Max) (not R))
			(let B (pop 'L)
				(inc 'I)
				(if (and (= 8 Term) (= I Max))
					(setq R (cons (& {mask} (| (>> -8 Acc) B)) I))
					(setq Acc (& {mask} (| (>> -7 Acc) (& 127 B))))
					(unless (bit? 128 B)
						(setq R (cons Acc I)) ) ) ) )
		R ) )
(de {p}_vi_be:len (V Max Term)
	(let N ({p}_groups V)
		(if (= 8 Term) (min N Max) N) ) )
""",
	"quic": """\
(de {p}_vi_quic (Msg At Max)
	(let B (car (nth Msg (inc At)))
		(when B
			(let N (>> (- (>> 6 B)) 1)
				(when (and (<= N Max) (>= (- (length Msg) At) N))
					(cons
						(& ({p}_read_be Msg At N) (dec (>> (- 2 (* 8 N)) 1)))
						N ) ) ) ) ) )
(de {p}_vi_quic:len (V Max)
	(cond ((< V 64) 1) ((< V 16384) 2) ((< V 1073741824) 4) (T 8)) )
""",
	"bijective": """\
# A following group adds one first, so no number has two spellings.
(de {p}_vi_bijective (Msg At Max)
	(let (L (nth Msg (inc At))  Acc 0  I 0  R NIL  Bad NIL)
		(while (and L (< I Max) (not R) (not Bad))
			(let B (pop 'L)
				(and (gt0 I) (inc 'Acc))
				(setq Acc (| (>> -7 Acc) (& 127 B)))
				(inc 'I)
				(cond
					((> Acc {mask}) (on Bad))
					((not (bit? 128 B)) (setq R (cons Acc I))) ) ) )
		R ) )
(de {p}_vi_bijective:len (V Max)
	(let N 1
		(while (>= V 128)
			(setq V (dec (>> 7 V)))
			(inc 'N) )
		N ) )
""",
	"lacing": """\
# Bytes that add up, each 255 but the last. Most is the largest it may be.
(de {p}_vi_lacing (Msg At Most)
	(let (L (nth Msg (inc At))  Acc 0  I 0  R NIL  Bad NIL)
		(while (and L (not R) (not Bad))
			(let B (pop 'L)
				(inc 'Acc B)
				(inc 'I)
				(cond
					((> Acc Most) (on Bad))
					((<> 255 B) (setq R (cons Acc I))) ) ) )
		R ) )
(de {p}_vi_lacing:len (V Most)
	(inc (/ V 255)) )
""",
	"ebml": """\
# The marker bit of the first byte says the width; KEEP leaves it in, an
# element's ID.
(de {p}_vi_ebml (Msg At Max Keep)
	(let B (car (nth Msg (inc At)))
		(when (and B (n0 B))
			(let N 1
				(until (bit? (>> (dec N) 128) B)
					(inc 'N) )
				(when (and (<= N Max) (>= (- (length Msg) At) N))
					(let V ({p}_read_be Msg At N)
						(cons (if Keep V (& V (dec (>> (* -7 N) 1)))) N) ) ) ) ) ) )
(de {p}_vi_ebml:len (V Max Keep)
	(if Keep
		(let N 1
			(while (>= V 256)
				(setq V (>> 8 V))
				(inc 'N) )
			N )
		(let N 1
			(while (and (< N 8) (>= V (dec (>> (* -7 N) 1))))
				(inc 'N) )
			N ) ) )
""",
	"utf8": """\
(de {p}_vi_utf8 (Msg At Max)
	(let (L (nth Msg (inc At))  B (pop 'L))
		(cond
			((not B) NIL)
			((< B 128) (cons B 1))
			(T
				(let (N 0  M 128  Acc 0)
					(while (and (gt0 M) (bit? M B))
						(inc 'N)
						(setq M (>> 1 M)) )
					(when (and (<= 2 N 7) (<= N Max) (>= (- (length Msg) At) N))
						(setq Acc (& B (>> N 127)))
						(and
							(fully
								'((C)
									(setq Acc (| (>> -6 Acc) (& 63 C)))
									(= 128 (& 192 C)) )
								(head (dec N) L) )
							(cons Acc N) ) ) ) ) ) ) )
(de {p}_vi_utf8:len (V Max)
	(if (< V 128)
		1
		(let N 2
			(while (and (< N 7) (>= V (>> (- (inc (* 5 N))) 1)))
				(inc 'N) )
			N ) ) )
""",
	"prefixed": """\
# The low PREFIX bits of a byte, all of them set saying groups follow: alone
# the value under BIG, a BER tag's; added to the prefix otherwise, HPACK's.
(de {p}_vi_prefixed (Msg At Max Prefix Big)
	(let (L (nth Msg (inc At))  Mask (dec (>> (- Prefix) 1))
			B (pop 'L)  Acc 0  I 1  R NIL  Bad NIL )
		(cond
			((not B) NIL)
			((<> Mask (& Mask B)) (cons (& Mask B) 1))
			(T
				(while (and L (< I Max) (not R) (not Bad))
					(let C (pop 'L)
						(setq Acc
							(if Big
								(| (>> -7 Acc) (& 127 C))
								(| Acc (>> (* -7 (dec I)) (& 127 C))) ) )
						(inc 'I)
						(cond
							((> Acc {mask}) (on Bad))
							((not (bit? 128 C))
								(or Big (inc 'Acc Mask))
								(if (> Acc {mask})
									(on Bad)
									(setq R (cons Acc I)) ) ) ) ) )
				R ) ) ) )
(de {p}_vi_prefixed:len (V Max Prefix Big)
	(let Mask (dec (>> (- Prefix) 1))
		(if (< V Mask)
			1
			(inc ({p}_groups (if Big V (- V Mask)))) ) ) )
""",
	"lebprefix": """\
(de {p}_vi_lebprefix (Msg At Max Prefix)
	(let (L (nth Msg (inc At))  B (pop 'L)  I 1  Shift Prefix  R NIL
			Bad NIL  Acc (and B (& B (dec (>> (- Prefix) 1)))) )
		(cond
			((not B) NIL)
			((not (bit? 128 B)) (cons Acc 1))
			(T
				(while (and L (< I Max) (not R) (not Bad))
					(let C (pop 'L)
						(setq Acc (| Acc (>> (- Shift) (& 127 C))))
						(inc 'Shift 7)
						(inc 'I)
						(cond
							((> Acc {mask}) (on Bad))
							((not (bit? 128 C)) (setq R (cons Acc I))) ) ) )
				R ) ) ) )
(de {p}_vi_lebprefix:len (V Max Prefix)
	(let Rest (>> Prefix V)
		(if (=0 Rest) 1 (inc ({p}_groups Rest))) ) )
""",
}


#: By family, what writes a number as few bytes as it needs, for the ones a
#: tlv item is written with. The caller has held the number to its type.
PUT = {
	"marked": """\
(de {p}_vi_marked:put (V Max Direct First Widths Big Mask)
	(if (< V Direct)
		(list V)
		(let N (find '((N) (< V (>> (* -8 N) 1))) Widths)
			(cons
				(+ First (dec (index N Widths)))
				(if Big ({p}_write_be V N) ({p}_write_le V N)) ) ) ) )
""",
	"leb": """\
(de {p}_vi_leb:put (V Max)
	(make
		(while (>= V 128)
			(link (| 128 (& 127 V)))
			(setq V (>> 7 V)) )
		(link V) ) )
""",
	"sleb": """\
(de {p}_vi_sleb:put (V Max)
	(let (N ({p}_vi_sleb:len V Max)
			W (if (lt0 V) (+ V (>> (* -7 N) 1)) V) )
		(make
			(for I N
				(link (if (= I N) W (| 128 (& 127 W))))
				(setq W (>> 7 W)) ) ) ) )
""",
	"be": """\
(de {p}_vi_be:put (V Max Term)
	(let L NIL
		(if (and (= 8 Term) (>= ({p}_groups V) Max))
			(prog
				(push 'L (& 255 V))
				(setq V (>> 8 V))
				(do (dec Max)
					(push 'L (| 128 (& 127 V)))
					(setq V (>> 7 V)) ) )
			(push 'L (& 127 V))
			(while (gt0 (setq V (>> 7 V)))
				(push 'L (| 128 (& 127 V))) ) )
		L ) )
""",
	"quic": """\
(de {p}_vi_quic:put (V Max)
	(let N ({p}_vi_quic:len V Max)
		({p}_write_be
			(+ V (>> (- 2 (* 8 N)) (dec (index N '(1 2 4 8)))))
			N ) ) )
""",
	"utf8": """\
(de {p}_vi_utf8:put (V Max)
	(if (< V 128)
		(list V)
		(let (N ({p}_vi_utf8:len V Max)  L NIL)
			(do (dec N)
				(push 'L (| 128 (& 63 V)))
				(setq V (>> 6 V)) )
			(cons (+ V (- 256 (>> (- N 8) 1))) L) ) ) )
""",
}


def family(decl: ast.VarintDecl) -> tuple[str, str]:
	"""The reader of an encoding, and what it takes after `Msg At` -- the
	same arguments `:len` takes after the value."""
	most = decl.max_bytes
	if decl.encoding in MARKED:
		direct, first, widths, big, mask = MARKED[decl.encoding]
		return "marked", (f"{most} {direct} {first}"
		                  f" '({' '.join(map(str, widths))})"
		                  f" {'T' if big else 'NIL'} {mask}")
	return {
		ast.VarintEncoding.LEB128:  ("leb", f"{most}"),
		ast.VarintEncoding.SLEB128: ("sleb", f"{most}"),
		ast.VarintEncoding.BE128:   ("be", f"{most} {decl.terminal_bits}"),
		ast.VarintEncoding.QUIC:    ("quic", f"{most}"),
		ast.VarintEncoding.BIJECTIVE128: ("bijective", f"{most}"),
		ast.VarintEncoding.LACING:  ("lacing", f"{(1 << decl.max_bits) - 1}"),
		ast.VarintEncoding.EBML:    ("ebml", f"{most} NIL"),
		ast.VarintEncoding.EBML_ID: ("ebml", f"{most} T"),
		ast.VarintEncoding.UTF8:    ("utf8", f"{most}"),
		ast.VarintEncoding.HPACK:   ("prefixed", f"{most} {decl.prefix} NIL"),
		ast.VarintEncoding.BERTAG:  ("prefixed", f"{most} 5 T"),
		ast.VarintEncoding.LEBPREFIX: ("lebprefix", f"{most} {decl.prefix}"),
	}[decl.encoding]


def runtime(prefix: str, families: set[str]) -> list[str]:
	"""The readers a file uses."""
	if not families:
		return []
	texts = [GROUPS] if families & {"leb", "be", "prefixed", "lebprefix"} else []
	texts += [TEXT[one] + (PUT[one] if f"{one}:put" in families else "")
	          for one in TEXT if one in families]
	return [one.format(p=prefix, mask=MASK) for one in texts]

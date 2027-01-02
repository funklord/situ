"""PicoLisp accessors: the fifth target (26.1505).

PicoLisp is the language respec and hembygd are written in and the one the
private trees use that situ did not generate ("PicoLisp was forgotten in
situ", the holder, 2026-12-15). tolk's message-ID catalogues are to be situ
schemas, and a PicoLisp program reading or writing one had nothing.

A message is a list of byte values, as respec reads a binary:
`(in File (make (while (rd 1) (link @))))` gives `(0 65 255 127)`.

This is the first slice, and it says so in what it emits. A member is read
where its offset is static and whole bytes and it is a plain integer --
unsigned or two's complement, big- or little-endian, of whole bytes up to
64 bits -- which is every scalar of a fixed header. Everything else is
declined in words, as the other four backends decline what they cannot
reach, never with a getter that answers something plausible. `validate`
is emitted only where every constraint the struct states is one this
checks: a partial one would accept what the others refuse.

A getter past the message's end answers 0, as the C, C++ and Rust getters
do; whether the message holds the struct is `<s>_fits`.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace

from situc import (
	ast, chars, element as elements, exact, grammar, tlv_read, tlv_write, traverse,
)
from situc.diagnostics import Diagnostic, SituError
from situc.unparse import expr_to_source
from situc.names import is_truth, parsed, read_whole
from situc.expr import SIGNED_LIMIT, evaluate, looked_up
from situc.invariant import paths_in
from situc.layout import BITS_PER_BYTE, Placement
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.types import ScalarKind
from situc.traverse import (arguments, arm_members, declared_depth, depth_limit, summed_width, takes_what_remains,
                            fields_named,
                            handed_range, holds_of, is_recursive, local_name, messages, pinned_runs,
                            run_equalities, positional, ArmRead, Positional,
                            RunEquality, RunLength, RunMatches, RunRule,
                            INNER, OUTER, PRIOR, THERE,
                            recursion_cycle,
                            data_sized, own_members, reserved_constraint, size_floor,
                            marker_argument, marker_literals, run_word,
                            join_of, Joined, element_lead, follow_of,
                            region_extent, LetSpelling, let_ranges, let_source,
                            read_lets,
                            must_be_terminated, spelling_check,
                            cap_bytes, cap_count, remaining_stride)
from situc.codegen import record_open, record_simple
from situc.codegen.c.names import c_name
from situc.codegen.picolisp import varint
from situc import __version__
from situc.layout import ValueRule
from situc.traverse import known_bound, known_cycle, past_the_minimum, tlv_admitted_tags, \
	tlv_single_tags, tlv_typed_tags
from situc.types import ScalarType, lookup
from situc.versions import described

#: What one member read into a size expression is held to, as the other
#: backends hold it (the runtimes' `LEAF_MAX`).
LEAF_MAX = (1 << 31) - 1

#: The constraints `validate` checks here. A struct stating any other kind
#: gets no `validate`, and the file says why.
CHECKED = ("must_eq", "min", "max")

RUNTIME = """\
# A message is a list of byte values, so reaching the byte at an offset is
# a walk from its head, and its length a walk of all of it. Within a call
# of a function below that walks -- each runs inside {p}_in -- the message
# is held as (Msg Off Tail Len Marks Top): the tail last reached and where
# it starts, the length once it is asked, and the tail at each 64th byte
# up to Top, the furthest passed, kept in an `enum` tree. A read at or past
# the last one walks on from there, and one behind it from the mark at or
# before it, so a walk over a run costs what the run does, not its square
# (26.1725). Outside every such call nothing is held, and a list changed
# between two calls is read anew. T stands where nothing is held, as no
# message is T.
(setq *{p}_held (list T 0 NIL NIL NIL 0))

(de {p}_in "Prg"
	(if (== Msg (car *{p}_held))
		(run "Prg")
		(let *{p}_held (list Msg 0 Msg NIL NIL 0)
			(run "Prg") ) ) )

# The tail of M from AT, as `(nth M (inc At))` is. Near the head a walk
# costs less than asking what is held, and nothing is held from there; a
# mark is only ever a byte of the message, so a frame cut short (below)
# shares them, and answers nothing at or past its end.
(de {p}_at (M At)
	(if (or (>= 128 At) (n== M (car *{p}_held)))
		(nth M (+ At 1))
		(let (H *{p}_held  Off (cadr H)  L (caddr H)  Top (get H 6))
			(cond
				((and (cadddr H) (>= At (cadddr H))) NIL)
				(T
					(when (> Off At)
						(setq Off (* 64 (/ At 64))
							L (if (=0 Off) M (car (enum? (get H 5) (/ Off 64)))) ) )
					(while (and L (>= At (+ Top 64)))
						(inc 'Top 64)
						(setq L (nth L (- Top Off -1))  Off Top)
						(if L
							(set (enum (nth H 5) (/ Top 64)) L  (nth H 6) Top)
							(dec 'Top 64) ) )
					(setq L (nth L (- At Off -1)))
					(set (cdr H) At  (cddr H) L)
					L ) ) ) ) )

# FUN of SRC cut short at END, as `(FUN (head END SRC))`, the frame of a
# `[holds]` run or of a sized variant: SRC itself, its cell before END
# ended there for the call and mended after, so a cut costs its step and
# not END, as a copy did (26.1726). A message END does not cut short is
# handed as it is, and one cut to nothing as `head` cuts it. What FUN
# answers that ends where the cut did is copied before the mend, so
# nothing handed back runs past the frame.
(de {p}_cut ("Src" "End" "Fun")
	(let ("H" (if (== "Src" (car *{p}_held))
				*{p}_held
				(list "Src" 0 "Src" NIL NIL 0) )
			"Off" (if (> "End" (cadr "H")) (cadr "H") 0)
			"Tail" (if (=0 "Off") "Src" (caddr "H"))
			"C" (and (gt0 "End") ({p}_at "Src" (dec "End"))) )
		(cond
			((le0 "End") ("Fun" (head "End" "Src")))
			((not (cdr "C")) ("Fun" "Src"))
			(T
				(let "D" (cdr "C")
					(finally (con "C" "D")
						(con "C" NIL)
						(let (*{p}_held (list "Src" "Off" "Tail" "End"
									(get "H" 5) (get "H" 6) )
								"R" ("Fun" "Src") )
							(if (and (pair "R") (== "C" (tail 1 "R")))
								(copy "R")
								"R" ) ) ) ) ) ) ) )

# How many bytes M holds, as `(length M)` says.
(de {p}_len (M)
	(let H *{p}_held
		(if (== M (car H))
			(or (cadddr H) (set (cdddr H) (length M)))
			(length M) ) ) )

# The reads every getter below shares.
(de {p}_byte (Msg At)
	(or (car (nth Msg (inc At))) 0) )

# How many bytes from AT are in SET: the whitespace a `skip` member owns.
(de {p}_lead (Msg At Set)
	(let (L (nth Msg (inc At))  N 0)
		(while (and L (member (car L) Set))
			(inc 'N)
			(pop 'L) )
		N ) )

# A number of WIDTH bytes from AT, its bytes taken from one tail; one
# before the message's start, or past its end, is 0.
(de {p}_read_be (Msg At Width)
	(let (N 0  L ({p}_at Msg (max 0 At)))
		(for I Width
			(setq N (| (>> -8 N) (if (lt0 (+ At I -1)) 0 (or (pop 'L) 0)))) )
		N ) )

(de {p}_read_le (Msg At Width)
	(let (N 0  L ({p}_at Msg (max 0 At)))
		(for I Width
			(setq N (| N (>> (- (* 8 (dec I)))
					(if (lt0 (+ At I -1)) 0 (or (pop 'L) 0)) ))) )
		N ) )

# Where the first of DELIMS -- each a list of bytes -- begins within LIMIT
# bytes of MSG from AT, and its length, as (Len . Took): the earliest, the
# longest where two start together, and (LIMIT . 0) where none is whole
# inside the window.
(de {p}_scan (Msg At Limit Delims)
	(let (L (head Limit (nth Msg (inc At)))  I 0  Found NIL)
		(while (and L (not Found))
			(let Best 0
				(for D Delims
					(when (and (> (length D) Best) (<= (+ I (length D)) Limit)
							(= D (head (length D) L)) )
						(setq Best (length D)) ) )
				(if (gt0 Best)
					(setq Found (cons I Best))
					(inc 'I)
					(pop 'L) ) ) )
		(or Found (cons Limit 0)) ) )

# The same of one delimiter DELIM where ESC makes the byte after it content,
# itself included.
(de {p}_scan_escaped (Msg At Limit Delim Esc)
	(let (L (head Limit (nth Msg (inc At)))  I 0  N (length Delim)  Found NIL)
		(while (and (not Found) (<= (+ I N) Limit))
			(cond
				((= (car L) Esc) (inc 'I 2) (setq L (cddr L)))
				((= Delim (head N L)) (setq Found (cons I N)))
				(T (inc 'I) (pop 'L)) ) )
		(or Found (cons Limit 0)) ) )

# L without the bytes of SET at either end: what `[trim]` leaves of a value.
(de {p}_trim (L Set)
	(let Kept (seek '((X) (not (member (car X) Set))) L)
		(flip (seek '((X) (not (member (car X) Set))) (reverse Kept))) ) )

# The digits of L as an exact decimal, (Significand Exponent), the value
# being Significand times ten to the Exponent: [-] digit+ [. digit+]
# [(e | E) [+ | -] digit+], as Python's `parse_scaled` reads it. NIL for
# a byte the grammar does not have, a significand outside LOW and HIGH,
# an exponent past 10^9 as it is read, or a power outside 32 bits.
(de {p}_scaled (L Low High)
	(let (Neg (= (car L) 45)  M 0  F 0  E 0  N 0  Ok T)
		(when Neg (pop 'L))
		(while (and L (<= 48 (car L) 57))
			(setq M (+ (* M 10) (- (pop 'L) 48)))
			(inc 'N) )
		(when (=0 N) (off Ok))
		(when (and Ok (= (car L) 46))
			(pop 'L)
			(setq N 0)
			(while (and L (<= 48 (car L) 57))
				(setq M (+ (* M 10) (- (pop 'L) 48)))
				(inc 'F)
				(inc 'N) )
			(when (=0 N) (off Ok)) )
		(when (and Ok (member (car L) '(101 69)))
			(pop 'L)
			(let Down (= (car L) 45)
				(when (member (car L) '(43 45)) (pop 'L))
				(setq N 0)
				(while (and Ok L (<= 48 (car L) 57))
					(if (> E 1000000000)
						(off Ok)
						(setq E (+ (* E 10) (- (pop 'L) 48)))
						(inc 'N) ) )
				(when (=0 N) (off Ok))
				(when Down (setq E (- E))) ) )
		(let V (if Neg (- M) M)
			(and Ok (not L) (<= Low V High)
				(<= -2147483648 (- E F) 2147483647)
				(list V (- E F)) ) ) ) )

# What byte B is worth as a digit of RADIX, either case, or NIL: the
# digits Python's `parse_uint` takes and `digit_of` asks after.
(de {p}_digit (B Radix)
	(let D (cond
			((not (num? B)) NIL)
			((<= 48 B 57) (- B 48))
			((<= 97 B 122) (- B 87))
			((<= 65 B 90) (- B 55)) )
		(and D (> Radix D) D) ) )

# Digits of RADIX as Python's `parse_uint` reads them: at least one, every
# byte a digit, and the value no more than LIMIT; NIL otherwise. A value
# past LIMIT stays past it whatever follows, so the read stops there.
(de {p}_uint (L Radix Limit)
	(let V 0
		(and L
			(fully '((B)
					(let D ({p}_digit B Radix)
						(and D (<= (setq V (+ (* V Radix) D)) Limit)) ) )
				L )
			V ) ) )

# The bitwise function OP over whole numbers in two's complement, where
# PicoLisp's own takes their magnitudes.
(de {p}_bitwise (Op A B)
	(let (M (** 2 (* 8 (inc (max 8 (size A) (size B)))))
			R (Op (if (lt0 A) (+ A M) A) (if (lt0 B) (+ B M) B)))
		(if (>= (* 2 R) M) (- R M) R) ) )

# A `number` (26.1983) from its high byte, as Python's `parse_bytes` and
# `parse_signed_bytes`: base 256, NIL past LIMIT, and no bytes are 0.
(de {p}_bytes (L Limit Signed)
	(let (V 0  N (length L)  Neg (and Signed L (>= (car L) 128)))
		(for B L (setq V (+ (* V 256) B)))
		(when Neg (dec 'V (** 256 N)))
		(and (>= V (- -1 Limit)) (<= V Limit) V) ) )

# And whether it is in no byte its value does not need.
(de {p}_bytes_minimal (L Signed)
	(cond
		((not Signed) (not (and L (=0 (car L)))))
		((cdr L)
			(let W (+ (* 256 (car L)) (cadr L))
				(and (>= W 128) (< W 65408)) ) )
		(T (and L T)) ) )

# The same with one leading `+` taken, as Python's `parse_uint_plus`.
(de {p}_uint_plus (L Radix Limit)
	({p}_uint (if (and (cdr L) (= (car L) 43)) (cdr L) L) Radix Limit) )

# The digits of a `[padded]` field, as Python's `padded_digits` has them:
# up to the first NUL or space, every byte after that a NUL or a space;
# a field of padding alone is a zero, and a malformed one no digits.
(de {p}_padded (L)
	(let D NIL
		(while (and L (not (member (car L) '(0 32))))
			(push 'D (pop 'L)) )
		(cond
			((find '((B) (not (member B '(0 32)))) L) NIL)
			(D (flip D))
			(T (list 48)) ) ) )

# A signed text number as Python's `parse_int` reads it: an optional `-`,
# then digits, the magnitude within LOW or HIGH as the sign says, and no
# `-0`.
(de {p}_int (L Radix Low High)
	(let Neg (= (car L) 45)
		(when Neg (pop 'L))
		(let V ({p}_uint L Radix (if Neg (- Low) High))
			(cond
				((not V) NIL)
				((not Neg) V)
				((=0 V) NIL)
				(T (- V)) ) ) ) )

# And with the sign spellings SIGNS admits, as `parse_int_signs`: 1 a
# leading `+`, 2 a `-0`.
(de {p}_int_signs (L Radix Low High Signs)
	(cond
		((and (bit? 1 Signs) (cdr L) (= (car L) 43)
				(not (member (cadr L) '(43 45))) )
			({p}_int (cdr L) Radix Low High) )
		((and (bit? 2 Signs) (cdr L) (= (car L) 45)
				(fully '((B) (= B 48)) (cdr L)) )
			0 )
		(T ({p}_int L Radix Low High)) ) )

# Whether digits keep the spelling RULES, as Python's `digits_spelled` asks:
# 1 refuses a leading zero, 2 an upper-case digit, 4 a lower-case one, the
# two cases only above radix ten. A `-` is skipped first, and a `+` where
# PLUS is: `digits_minimal` is RULES 3 without it.
(de {p}_spelled (L Radix Rules Plus)
	(when (or (= (car L) 45) (and Plus (= (car L) 43)))
		(pop 'L) )
	(and L
		(not (and (bit? 1 Rules) (cdr L) (= (car L) 48)
				({p}_digit (cadr L) Radix) ) )
		(or (<= Radix 10)
			(and
				(not (and (bit? 2 Rules) (find '((B) (<= 65 B 70)) L)))
				(not (and (bit? 4 Rules) (find '((B) (<= 97 B 102)) L))) ) )
		T ) )

# A run of N structs from O, each as long as SIZE says: a number, or the
# function that measures one. With STOP, where element STOP starts, or NIL;
# without, how many the frame holds and where the last of them ends. A
# struct of no bytes, or past the frame, ends the walk. With SAME all are as
# long as the first, and as many as fit are stepped over at once.
(de {p}_walk (Msg O N Size Stop Same)
	(let (K 0  End (length Msg)  Bad NIL  R NIL)
		(while (and (< K N) (< O End) (not Bad) (not R))
			(let S (if (num? Size) Size (apply Size (list Msg O)))
				(cond
					((or (=0 S) (> S (- End O))) (on Bad))
					((= K Stop) (setq R O))
					(Same
						(let By (min (- (or Stop N) K) (/ (- End O) S))
							(inc 'O (* By S))
							(inc 'K By) ) )
					(T (inc 'O S) (inc 'K)) ) ) )
		(if Stop R (cons K O)) ) )

# Whether a run of bytes is UTF-8 as RFC 3629 has it, no overlong form and no
# surrogate half, and whether it is ASCII. A lead byte says how many follow
# and what the first of them may be.
(de {p}_utf8 (L)
	(let Ok T
		(while (and Ok L)
			(let (B (pop 'L)
					X (cond
						((<= B 127) '(0))
						((<= 194 B 223) '(1 128 . 191))
						((= B 224) '(2 160 . 191))
						((= B 237) '(2 128 . 159))
						((<= 225 B 239) '(2 128 . 191))
						((= B 240) '(3 144 . 191))
						((<= 241 B 243) '(3 128 . 191))
						((= B 244) '(3 128 . 143)) ) )
				(cond
					((not X) (off Ok))
					((gt0 (car X))
						(setq Ok (and L (<= (cadr X) (pop 'L) (cddr X))))
						(do (dec (car X))
							(setq Ok (and Ok L (<= 128 (pop 'L) 191))) ) ) ) ) )
		Ok ) )

(de {p}_ascii (L)
	(fully '((B) (<= B 127)) L) )

# UTF-16 as Python's strict decoder reads it: whole code units, and a
# surrogate only as the first of a pair followed by the second (0044).
(de {p}_utf16 (L Big)
	(let Ok (not (bit? 1 (length L)))
		(while (and Ok L)
			(let U (if Big (+ (* 256 (pop 'L)) (pop 'L)) (+ (pop 'L) (* 256 (pop 'L))))
				(cond
					((<= 56320 U 57343) (off Ok))
					((<= 55296 U 56319)
						(setq Ok (and L
							(<= 56320
								(if Big (+ (* 256 (pop 'L)) (pop 'L)) (+ (pop 'L) (* 256 (pop 'L))))
								57343 ) ) ) ) ) ) )
		Ok ) )

# Whether a run of bytes is a word of a grammar: its DFA as the class of each
# byte value, a row of next states for each state, and those that accept.
(de {p}_word (L Classes Rows Accept)
	(let S 0
		(for B L
			(setq S (get Rows (inc S) (inc (get Classes (inc B))))) )
		(bool (member S Accept)) ) )

# Where each of up to N structs from O starts, as far as the frame holds
# them: what a rule over a run's elements asks of each.
(de {p}_places (Msg O N Size)
	(let (End (length Msg)  Bad NIL)
		(make
			(while (and (gt0 N) (< O End) (not Bad))
				(let S (if (num? Size) Size (apply Size (list Msg O)))
					(if (or (=0 S) (> S (- End O)))
						(on Bad)
						(link O)
						(inc 'O S)
						(dec 'N) ) ) ) ) ) )

# A run that ends after the element MORE denies: where each element starts,
# where the last ends, and whether the run ended by its own rule rather than
# the frame's end or an element that overruns it.
(de {p}_while (Msg O Size More Cap)
	(let (End (length Msg)  Found NIL  N 0  Bad NIL  Ended NIL)
		(while (and (< O End) (not Bad) (not Ended) (or (not Cap) (< N Cap)))
			(let S (if (num? Size) Size (apply Size (list Msg O)))
				(if (or (=0 S) (> S (- End O)))
					(on Bad)
					(push 'Found O)
					(inc 'N)
					(unless (apply More (list Msg O (+ O S)))
						(on Ended) )
					(inc 'O S) ) ) )
		(list (flip Found) O (or Ended (and Cap (= N Cap)))) ) )

# The same of a run one of DELIMS ends, where an element would start; the
# last of them ends past the delimiter. With LEAD, the bytes an element
# would skip first, which a delimiter may stand behind (26.995). No element
# starts with fewer than ROOM bytes left, the one delimiter's width, as
# every reader walks such a run: one byte left beside a CR LF is none.
(de {p}_until (Msg O Size Delims Room Lead)
	(let (End (length Msg)  Found NIL  Bad NIL  Ended NIL)
		(while (and (<= (+ O Room) End) (not Bad) (not Ended))
			(let (W (if Lead ({p}_lead Msg O Lead) 0)
					L (nth Msg (inc (+ O W)))
					D (find '((X) (= X (head (length X) L))) Delims) )
				(if D
					(prog (on Ended) (inc 'O (+ W (length D))))
					(let S (if (num? Size) Size (apply Size (list Msg O)))
						(if (or (=0 S) (> S (- End O)))
							(on Bad)
							(push 'Found O)
							(inc 'O S) ) ) ) ) )
		(list (flip Found) O Ended) ) )

# The same of a run that fills the frame: it ended where its last element
# does, and what is left over is no element.
(de {p}_rest (Msg O Size)
	(let (End (length Msg)  Found NIL  Bad NIL)
		(while (and (< O End) (not Bad))
			(let S (if (num? Size) Size (apply Size (list Msg O)))
				(if (or (=0 S) (> S (- End O)))
					(on Bad)
					(push 'Found O)
					(inc 'O S) ) ) )
		(list (flip Found) O (not Bad)) ) )

# How many structs from O add up to GOAL by what ADDS says of each: one more
# than the frame holds where it ends first, as in the other languages.
(de {p}_tally (Msg O Goal Size Adds)
	(let (N 0  Sum 0  End (length Msg)  Ok T)
		(while (and Ok (> End O) (> Goal Sum))
			(let S (if (num? Size) Size (apply Size (list Msg O)))
				(if (or (=0 S) (> S (- End O)))
					(off Ok)
					(inc 'Sum (max 0 (apply Adds (list Msg O))))
					(inc 'O S)
					(inc 'N) ) ) )
		(if (> Goal Sum) (inc N) N) ) )

# Whether the frame holds all N, and CHECK each. One of no bytes is the same
# bytes as every one behind it, so those are not asked again; where the frame
# has ended it is taken for one cut short, as in the other languages.
(de {p}_each (Msg O N Size Check)
	(let (K 0  End (length Msg)  Ok T)
		(while (and Ok (< K N))
			(let S (if (num? Size) Size (apply Size (list Msg O)))
				(if (or (>= O End) (> S (- End O)) (not (apply Check (list Msg O))))
					(off Ok)
					(inc 'O S)
					(if (=0 S) (setq K N) (inc 'K)) ) ) )
		Ok ) )

# Whether all N structs from O are whole in the frame and pass CHECK: a
# count in a window the window ends first is refused, as every reader
# walks a sized arm's run since 26.1683 (26.1742).
(de {p}_upto (Msg O N Size Check)
	(let (K 0  End (length Msg)  Ok T)
		(while (and Ok (< K N) (< O End))
			(let S (if (num? Size) Size (apply Size (list Msg O)))
				(if (or (> S (- End O)) (not (apply Check (list Msg O))))
					(off Ok)
					(inc 'O S)
					(inc 'K) ) ) )
		(and Ok (= K N)) ) )

# N as WIDTH bytes, most significant first or last; a negative N as its
# two's complement.
(de {p}_write_be (N Width)
	(let V (if (lt0 N) (+ N (>> (- (* 8 Width)) 1)) N)
		(make
			(for I Width
				(link (& 255 (>> (* 8 (- Width I)) V))) ) ) ) )

(de {p}_write_le (N Width)
	(reverse ({p}_write_be N Width)) )

# Two's complement of an unsigned WIDTH-byte value.
(de {p}_signed (N Width)
	({p}_signed_bits N (* 8 Width)) )

(de {p}_signed_bits (N Width)
	(if (bit? (>> (- (dec Width)) 1) N)
		(- N (>> (- Width) 1))
		N ) )

# WIDTH bits from bit OFF after the byte at AT, 0 where MSG does not hold
# every byte they touch. MSB: bit 0 is the first byte's most significant.
(de {p}_bits (Msg At Off Width Msb)
	(let (N (inc (/ (+ Off Width -1) 8)))
		(if (< (- (length Msg) At) N)
			0
			(& (dec (>> (- Width) 1))
				(if Msb
					(>> (- (* 8 N) Off Width) ({p}_read_be Msg At N))
					(>> Off ({p}_read_le Msg At N)) ) ) ) ) )
"""

#: A run of structs one of DELIMS ends `before`, where an element would
#: start: the delimiter is the next member's and is not taken, and it is
#: looked for wherever a byte is left, as Python's walk looks (26.1694).
#: Written only into a file that walks one.
BEFORE = """# Where each element of a run from O starts until one of DELIMS stands
# where the next would, which the run leaves for what follows: where the
# last ends, and whether a delimiter ended it.
(de {p}_before (Msg O Size Delims)
	(let (End (length Msg)  Found NIL  Bad NIL  Ended NIL)
		(while (and (< O End) (not Bad) (not Ended))
			(let L (nth Msg (inc O))
				(if (find '((X) (= X (head (length X) L))) Delims)
					(on Ended)
					(let S (if (num? Size) Size (apply Size (list Msg O)))
						(if (or (=0 S) (> S (- End O)))
							(on Bad)
							(push 'Found O)
							(inc 'O S) ) ) ) ) )
		(list (flip Found) O Ended) ) )
"""

#: A run of structs each handed what its own index decides, `Nth` where it
#: is evaluated (26.1897). Written only into a file that walks one.
INDEXED = """# Where each element of a run from O starts, where the last ends, and
# whether the run ended by its own rule, with `Nth` the index of the one
# being measured: N of them, or to the frame's end, or after the one MORE
# denies and no more than CAP, or where one of DELIMS stands for one, ROOM
# and LEAD as `_until` has them. With PASS an element of no bytes is one of
# the N, and not the walk's end, up to as many as a frame may declare.
(de {p}_indexed (Msg O N Size Pass More Cap Delims Room Lead)
	(let (Nth 0  End (length Msg)  Found NIL  Bad NIL  Ended NIL)
		(while
			(and
				(not Bad)
				(not Ended)
				(or (not N) (< Nth N))
				(or (not Cap) (< Nth Cap))
				(if Pass (>= End O) (>= End (+ O (or Room 1)))) )
			(let (W (if Lead ({p}_lead Msg O Lead) 0)
					L (and Delims (nth Msg (inc (+ O W))))
					D (find '((X) (= X (head (length X) L))) Delims) )
				(if D
					(prog (on Ended) (inc 'O (+ W (length D))))
					(let S (if (num? Size) Size (apply Size (list Msg O)))
						(if
							(or
								(> S (- End O))
								(and
									(=0 S)
									(or (not Pass) (>= Nth (+ (* 8 (- End At)) EMPTIES))) ) )
							(on Bad)
							(push 'Found O)
							(and More (not (apply More (list Msg O (+ O S)))) (on Ended))
							(inc 'Nth)
							(inc 'O S) ) ) ) ) )
		(list (flip Found) O
			(cond
				(N (= Nth N))
				((or More Delims) (or Ended (and Cap (= Nth Cap))))
				(T (not Bad)) ) ) ) )
""".replace("EMPTIES", str(traverse.EMPTIES))


def _all_of(check: str, walk: str) -> str:
	"""Whether CHECK, a function, holds of each element WALK found, with
	`Nth` its index."""
	return (f"(let Nth -1 (fully '((O) (inc 'Nth) ({check} Msg O))"
	        f" (car {walk})))")


#: How long a struct that can hold itself is, worked out once in a call.
#: Written only into a file that has one.
ONCE = """# What PRG measures, once for each KEY in a call: a struct that can hold
# itself is asked how long it is by its own `validate`, by whoever holds
# it, and by a run's condition behind it, which at two askings a level is
# 2^64 of them down a JSON array 64 deep. Kept with how many levels
# beneath it PRG reached, as the answer stands from any level those fit
# under BOUND from; one the bound cut short stands from its own DEEP alone
# and is kept by that (26.1751).
(setq *{p}_reach 0)

(de {p}_once ("Key" "Deep" "Bound" . "Prg")
	(unless (nth *{p}_held 7)
		(conc *{p}_held (list NIL NIL)) )
	(let ("H" (nth *{p}_held 7)
			"At" (+ "Deep" 1 (* "Key" (+ "Bound" 1)))
			"V" (car (enum? (car "H") "Key")) )
		(unless (and "V" (>= "Bound" (+ "Deep" (cdr "V"))))
			(setq "V" (car (enum? (cadr "H") "At"))) )
		(unless "V"
			(let *{p}_reach "Deep"
				(let "R" (run "Prg")
					(setq "V" (cons "R" (- *{p}_reach "Deep")))
					(if (> *{p}_reach "Bound")
						(set (enum (cdr "H") "At") "V")
						(set (enum "H" "Key") "V") ) ) ) )
		(setq *{p}_reach (max *{p}_reach (+ "Deep" (cdr "V"))))
		(car "V") ) )
"""

#: What a run states that changes nothing about its bytes: each is a check,
#: and a struct with one `_run_checks` does not ask gets no `validate` here.
#: `[secret]` says the run is erased when done with, which reading asks
#: nothing of.
STATED = frozenset({"must_eq", "holds", "matches", "chars", "encoding",
                    "secret", "nul_terminated"})

#: And of a condition.
COMPARED = {"==": "=", "!=": "<>", "<": "<", "<=": "<=", ">": ">", ">=": ">="}

#: What is read as an integer: a `bit` is one of one bit.
INTEGERS = (ScalarKind.UINT, ScalarKind.SINT, ScalarKind.BIT)

#: The operators of a size, with PicoLisp's name for each. `/` truncates and
#: integers have no width there. PicoLisp's bitwise ones take magnitudes
#: where Python's are two's complement: `_bitwise` asks the runtime's where
#: an operand may be negative (26.1982).
OPERATORS = {"+": "+", "-": "-", "*": "*", "/": "/", "%": "%",
             "&": "&", "|": "|", "^": "x|"}


@dataclass
class Emitted:
	text: str
	name: str
	#: Diagnostics, as the other backends hand back: none yet.
	warnings: list[Diagnostic] = field(default_factory=list)

	def files(self) -> dict[str, str]:
		return {f"{self.name}.l": self.text}


#: The members whose functions take a trailing `_`, as (struct, member):
#: those whose name collided with one this backend gives the struct itself,
#: found by `generate` reading its emission back (0062, amended).
_moved: set[tuple[str, str]] = set()

#: The structs being written, which an element of a run is found by (26.1895).
_structs: dict[str, ResolvedStruct] = {}


def _member(prefix: str, struct: str, member: str) -> str:
	"""The function that reads `member` of `struct`.

	`situ_section_header_size` was both ELF's section header's size, 64, and
	its member `size`, and PicoLisp took the later `de` without a word: who
	asked the struct's size got the member. The holder settled the rule for
	the other backends on 2026-12-12, and it holds here: the schema keeps
	its names and the member's function moves, `situ_section_header_size_`
	(26.1559)."""
	return f"{prefix}_{struct}_{member}" + ("_" if (struct, member) in _moved
	                                        else "")


def _without(missing: list[str], reason: str) -> bool:
	"""`False`, with `reason` kept for the line that declines the validate:
	every one said "it states what this slice does not check" -- 300 of the
	corpus's 635 structs -- and which part did was a reading away."""
	missing.append(reason)
	return False


def _order(placement: Placement) -> str | None:
	"""`big` or `little`, whatever spelling the layout holds it in."""
	if placement.endian is None:
		return None
	return str(getattr(placement.endian, "value", placement.endian))


def _readable(struct: ResolvedStruct, placement: Placement,
		marked: bool = False) -> str | None:
	"""Why this member has no getter here, or None where it has one.

	`marked`: its byte order is a marker field's of this struct, which the
	getter reads first (`_marked`)."""
	scalar = placement.scalar
	if placement.path != f"{struct.name}.{placement.name}":
		return "it is inside another member, which this slice does not reach"
	if placement.kind != "field" or scalar is None:
		return "it is not a scalar"
	if placement.codec is not None:
		return "it is behind a codec"
	if placement.array_count is not None or placement.sized_by is not None \
			or placement.size_expr is not None or placement.varint:
		return "it is a run, or the data sizes it"
	if placement.parameter:
		return "it is an argument"
	if placement.radix is not None or placement.scaled:
		return "it is a number written in digits"
	if placement.skip or placement.trimmed:
		return "something leads or trails it on the wire"
	if placement.located is not None or placement.delimiters \
			or placement.from_end is not None:
		return "where it sits is the data's to say"
	if placement.since is not None \
			or getattr(placement.on_read, "value", "none") != "none" \
			or placement.register is not None:
		return "reading it is more than a load"
	# A fixed-point number is its stored integer, as every backend hands
	# it out, the scale the header's (26.1696); one with a bound stated in
	# its own units is not compared here.
	fixed = scalar.kind in (ScalarKind.SFIXED, ScalarKind.UFIXED) \
		and not placement.attrs
	if scalar.kind not in INTEGERS and not scalar.is_bcd and not fixed \
			or scalar.frac_bits and not fixed \
			or scalar.is_bcd and scalar.signed:
		return f"`{placement.type_name}` is not a plain integer"
	# A BCD number may be narrower than its digits, `bcd2 seconds [bits =
	# 7]`: its bits, read as its digits (26.1695).
	if scalar.bits > 64 or placement.size_bits != scalar.bits \
			and not (scalar.is_bcd and placement.size_bits < scalar.bits):
		return "its width is not its type's"
	if _in_bits(placement):
		return None if placement.bit_order is not None \
			else "no bit order says which bits it is"
	if scalar.bits > BITS_PER_BYTE and _order(placement) not in ("big", "little") \
			and not marked:
		return "its byte order is the host's"
	return None


def _one_scalar(placement: Placement) -> bool:
	"""Whether it is one number, `[since]`'s first shape, bits included."""
	return placement.scalar is not None and placement.array_count is None \
		and placement.sized_by is None and placement.size_expr is None \
		and placement.repeat_while is None and not placement.delimiters


def _versioned(placement: Placement) -> bool:
	"""Whether a `[since]` member, or arm, is one scalar of whole bytes, which
	this gates on the version where it reads it; any other of a struct's own
	is gated by `_aged`, whatever reads it."""
	return placement.kind == "field" and placement.scalar is not None \
		and placement.array_count is None and not placement.peek \
		and placement.size_bits % BITS_PER_BYTE == 0 \
		and placement.size_max_bits == placement.size_bits \
		and not _in_bits(placement)


@dataclass(frozen=True)
class Marked:
	"""Where the marker stating a member's byte order sits in its struct,
	and the values that say little-endian (section 8.3)."""

	at: int
	width: int
	little: tuple[int, ...]
	#: `Arg_order` where the marker is handed in as an argument -- TIFF's
	#: directory, a pcap record -- the value as the caller read it.
	argument: str | None = None


def _marked(schema: ast.Schema, struct: ResolvedStruct,
		placement: Placement, env: object) -> Marked | None:
	"""The marker field of this struct that states `placement`'s byte order,
	at an offset it does not move from, or the argument it is handed in;
	None for none at all."""
	if placement.marker is None:
		return None
	given = marker_argument(struct, placement)
	if given is not None:
		typed = next((one for one in schema.decls
		              if isinstance(one, ast.EndianMarkerDecl)
		              and one.name == given.type_name), None)
		if typed is None:
			return None
		return Marked(0, 0, tuple(marker_literals(typed, "little", env)),
		              argument=f"Arg_{given.name}")
	held = next((one for one in struct.layout.placements
	             if one.path == f"{struct.name}.{placement.marker}"), None)
	decl = next((one for one in schema.decls
	             if isinstance(one, ast.EndianMarkerDecl)
	             and held is not None and one.name == held.type_name), None)
	if held is None or decl is None or held.offset_bits is None \
			or held.offset_bits % BITS_PER_BYTE or held.size_bits % BITS_PER_BYTE:
		return None
	return Marked(held.offset_bits // BITS_PER_BYTE,
	              held.size_bits // BITS_PER_BYTE,
	              tuple(marker_literals(decl, "little", env)))


def _in_bits(placement: Placement) -> bool:
	"""Whether this member shares a byte with another, where it sits or
	for its width."""
	scalar = placement.scalar
	return scalar is not None and (
		scalar.bits % BITS_PER_BYTE != 0
		or (placement.offset_bits or 0) % BITS_PER_BYTE != 0)


def _bit_getter(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, bit: int) -> tuple[str, str]:
	"""A getter of a bit-packed member, `bit` bits past the byte at `at`,
	and the read in it."""
	scalar = placement.scalar
	assert scalar is not None
	msb  = "T" if placement.bit_order is ast.BitOrder.MSB_FIRST else "NIL"
	read = f"({prefix}_bits Msg (+ At {at}) {bit} {scalar.bits} {msb})"
	if scalar.signed:
		read = f"({prefix}_signed_bits {read} {scalar.bits})"
	return (f"# {placement.path}: {placement.type_name}, {scalar.bits} bits"
	        f" from bit {bit} of the byte at {at}\n"
	        f"(de {_member(prefix, struct.name, placement.name)} (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t{read} )\n"), read


def _bcd(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, bit: int, marked: Marked | None) -> tuple[str, str, str]:
	"""A packed BCD number's getter, its value as Python's `bcd_decode`
	reads it -- each of its digits' nibbles, the lowest last, whatever
	its bits say past them -- and what `validate` asks, `bcd_valid`: no
	nibble of its digits above nine (26.1695). Its bits as they stand,
	`[bits = 7]` too."""
	scalar = placement.scalar
	assert scalar is not None
	width = placement.size_bits
	if bit or _in_bits(placement):
		msb = "T" if placement.bit_order is ast.BitOrder.MSB_FIRST else "NIL"
		raw = f"({prefix}_bits Msg (+ At {at}) {bit} {width} {msb})"
	else:
		raw = _getter(prefix, struct, placement, at, marked)[1]
	digits = range(scalar.digits)
	value = " ".join(f"(* {10 ** i} (& 15 (>> {4 * i} R)))" if i else "(& 15 R)"
	                 for i in digits)
	valid = " ".join(f"(> 10 (& 15 (>> {4 * i} R)))" if i else "(> 10 (& 15 R))"
	                 for i in digits)
	value = f"(let R {raw} (+ {value}))"
	return (f"# {placement.path}: {placement.type_name}, {scalar.digits} decimal"
	        f" digits in {width} bits at {at}\n"
	        f"(de {_member(prefix, struct.name, placement.name)} (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t{value} )\n"), value, f"(let R {raw} (and {valid}))"


def _varint_value(placement: Placement, family: str) -> str:
	"""The number `(car R)` stands for: of a zigzag one, its half."""
	if placement.varint_signed and family != "sleb":
		return "(if (bit? 1 (car R)) (- -1 (>> 1 (car R))) (>> 1 (car R)))"
	return "(car R)"


def _varint(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, declared: ast.VarintDecl
		) -> tuple[str, str, str, str] | None:
	"""A varint's getter -- NIL where the bytes are no number of its
	encoding, or where a `minimal` one is spelled longer than it need be,
	as Python's raises -- its `:len` in bytes, 0 where it cannot be read,
	and the family its reader is of. Then how it is read, `(number . bytes)`
	or NIL, and what is made of that, `%s`."""
	if placement.kind != "field" or placement.array_count is not None \
			or placement.sized_by is not None or placement.size_expr \
			or placement.delimiters or placement.repeat_while is not None \
			or placement.codec is not None or placement.located is not None \
			or placement.peek or placement.skip or placement.trimmed \
			or placement.since is not None or placement.from_end is not None \
			or placement.type_name != declared.name:
		return None
	name, tail = varint.family(declared)
	local = f"{_member(prefix, struct.name, placement.name)}"
	value = _varint_value(placement, name)
	spelled = (f"(= (cdr R) ({prefix}_vi_{name}:len (car R) {tail})) "
	           if declared.minimal else "")
	return (f"# {placement.path}: a {declared.name} at {at}, and how many"
	        " bytes it takes\n"
	        f"(de {local}:read (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t({prefix}_vi_{name} Msg (+ At {at}) {tail}) )\n"
	        f"(de {local} (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t(let R ({local}:read Msg At)\n"
	        f"\t\t(and R {spelled}{value}) ) )\n"
	        f"(de {local}:len (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t(or (cdr ({local}:read Msg At)) 0) )"), name, (
		f"({prefix}_vi_{name} Msg (+ At {at}) {tail})"), (
		f"(let R %s (and R {spelled}{value}))")


def _varint_run(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, declared: ast.VarintDecl, read: Mapping[str, str],
		constants: dict[str, int]) -> tuple[str, str, list[str]] | None:
	"""A run of varints, walked as Python's `_span` walks it (26.1671): the
	whole ones from `at`, as many as the run says or, `[remaining]`, to the
	frame's end, stopping where the frame ends or one is cut short. Its
	text, its family, and the checks `validate` asks: every one the count
	says, or the walk reaching the frame's end; and of a `minimal` one, no
	element spelled longer than it needs (26.1572). None where this does
	not walk it. The frame's end is measured once: `(length Msg)` walks
	the list, and asked per element it made the walk quadratic."""
	if placement.kind != "field" or placement.scalar is not None \
			or placement.type_name != declared.name \
			or placement.delimiters \
			or placement.repeat_while is not None or placement.codec \
			or placement.located is not None or placement.peek \
			or placement.skip or placement.trimmed or placement.attrs \
			or placement.since is not None or placement.from_end is not None \
			or placement.pinned_bits is not None:
		return None
	rest = placement.sized_by == "remaining"
	if rest and (placement.tail_bytes or placement.tail_ast is not None):
		return None
	# The count as Python's `_count` holds it, `nonneg(leaf(n))`, or the
	# one the schema states, which Python holds whole too since 26.1679:
	# `v x[2]` with its second element cut short is refused (26.1682).
	counted = placement.sized_by if placement.array_count is None else None
	bound = ("NIL" if rest else str(placement.array_count)
	         if placement.array_count is not None else
	         f"(max 0 (min {LEAF_MAX} {read[counted]}))"
	         if counted is not None and counted in read else None)
	# Or arithmetic over the members, `v x[n & 1]` (26.1998).
	if placement.size_expr is not None and placement.length_ast is not None:
		sized = _size(prefix, struct, placement.length_ast, read, at, constants)
		bound = None if sized is None else f"(max 0 {sized})"
	if bound is None:
		return None
	name, tail = varint.family(declared)
	local = _member(prefix, struct.name, placement.name)
	walk  = f"({local}:walk Msg At)"
	long_ = (f"\t\t\t(unless (= (cdr R) ({prefix}_vi_{name}:len (car R) {tail}))"
	         " (setq Long T))\n" if declared.minimal else "")
	checks = [f"(= (cadr {walk}) (max 0 (- (length Msg) At {at})))" if rest
	          else f"(= (car {walk}) {bound})"]
	# And no more than its `max` of them (26.1802).
	if rest and placement.remaining_cap is not None:
		checks.append(f"(<= (car {walk}) {placement.remaining_cap})")
	if declared.minimal:
		checks.append(f"(not (cddr {walk}))")
	# An element by its number, as `_at` has it elsewhere (26.1998).
	plain = (f"\t\t\t\t(NIL (= (cdr R) ({prefix}_vi_{name}:len (car R) {tail})))\n"
	         if declared.minimal else "")
	return (f"# {placement.path}: {declared.name}s at {at}, as many as"
	        f" {'the frame holds' if rest else 'the run says'}, as (Count"
	        " Bytes . Long): how many are whole, the bytes they take, and"
	        " whether one is spelled longer than it needs\n"
	        f"(de {local}:walk (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t(let (O (+ At {at})  End (length Msg)  N {bound}  Seen 0  Took 0"
	        "  R NIL  Long NIL)\n"
	        f"\t\t(while (and (or (not N) (< Seen N)) (< (+ O Took) End)\n"
	        f"\t\t\t\t(setq R ({prefix}_vi_{name} Msg (+ O Took) {tail})) )\n"
	        f"{long_}"
	        f"\t\t\t(inc 'Took (cdr R))\n"
	        f"\t\t\t(inc 'Seen) )\n"
	        f"\t\t(cons Seen Took Long) ) )\n"
	        f"(de {local}:count (Msg At)\n\t(default At 0)\n"
	        f"\t{bound if not rest else f'(car {walk})'} )\n"
	        f"(de {local}:len (Msg At)\n\t(default At 0)\n\t(cadr {walk}) )\n"
	        f"(de {local}:value (Msg At I)\n"
	        f"\t(default At 0)\n"
	        f"\t(let (O (+ At {at})  End (length Msg)  N {bound}  R NIL)\n"
	        f"\t\t(and (>= I 0) (or (not N) (< I N))\n"
	        f"\t\t\t(loop\n"
	        f"\t\t\t\t(NIL (and (< O End)"
	        f" (setq R ({prefix}_vi_{name} Msg O {tail}))))\n"
	        f"{plain}"
	        f"\t\t\t\t(T (=0 I) {_varint_value(placement, name)})\n"
	        f"\t\t\t\t(inc 'O (cdr R))\n"
	        f"\t\t\t\t(dec 'I) ) ) ) )"
	        ), name, checks


def _plain(expr: ast.Expr) -> bool:
	"""Whether a tag's arithmetic is the same number here as in Python:
	over values that cannot be negative, and with nothing Python raises
	over, a divisor or a shift that is not a literal (26.1672)."""
	if isinstance(expr, (ast.IntLiteral, ast.NameRef)):
		return True
	if not isinstance(expr, ast.Binary):
		return False
	if expr.op in ("/", "%", "<<", ">>") \
			and not isinstance(expr.right, ast.IntLiteral):
		return False
	return expr.op in ("+", "*", "/", "%", "&", "|", "^", "<<", ">>") \
		and _plain(expr.left) and _plain(expr.right)


def _tlv(prefix: str, struct: ResolvedStruct, placement: Placement, at: str,
		varints: Mapping[str, ast.VarintDecl], constants: dict[str, int],
		structs: dict[str, ResolvedStruct], validated: set[str],
		families: set[str], schema: ast.Schema) -> str | None:
	"""A `tlv` region to the frame's end, walked as Python's `_whole` walks
	it (26.1672): each item's tag, its parts, its value's extent as the
	dispatch says, and what `known`, `unknown = error`, `duplicate_tags =
	error`, `ordering = ascending` and a `type` ask of it, every item whole
	and the last ending where the frame does. `:whole` says so, and handed
	EACH it asks nothing of an item but its extent and keeps what it found,
	for the getters (26.1961). An `end` tag where an item would start ends
	it, and `:len` is how much of the frame that leaves behind it. None where
	this does not walk it: an order a marker states, arithmetic Python raises
	over."""
	grammar = placement.tlv_grammar
	if grammar is None or not grammar.walkable or placement.attrs \
			or placement.marker is not None:
		return None
	order = _order(placement)
	local = _member(prefix, struct.name, placement.name)
	fail  = f"(throw '{local} NIL)"

	def number(width: int) -> str | None:
		"""A scalar of `width` bytes at `P`, in the region's order."""
		if width > 1 and order not in ("big", "little"):
			return None
		return f"({prefix}_read_{'le' if order == 'little' else 'be'} Msg P {width})"

	def varint_at(name: str | None) -> tuple[ast.VarintDecl, str, str] | None:
		"""A declared varint's reader and what it takes after `Msg At`."""
		declared = varints.get(name or "")
		if declared is None:
			return None
		family, tail = varint.family(declared)
		families.add(family)
		return declared, family, tail

	def spelled(found: tuple[ast.VarintDecl, str, str], value: str,
			used: str) -> str:
		"""A `minimal` one in its one spelling, as `_tlv_spelled` asks."""
		declared, family, tail = found
		return (f"(unless (= {used} ({prefix}_vi_{family}:len {value} {tail}))"
		        f" {fail})" if declared.minimal else "")

	def held(head: str, body: list[str]) -> list[str]:
		"""`head`, and `body` inside it, what is empty left out."""
		inside = [f"\t{one}" for one in body if one]
		return [head, *inside[:-1], inside[-1] + " )"]

	lines: list[str] = []
	tag_varint = None
	if placement.tlv_tag_bits is None:
		tag_varint = varint_at(placement.tlv_tag_varint)
		if tag_varint is None:
			return None
		_, family, tail = tag_varint
		lines += [*held(f"(let R ({prefix}_vi_{family} Msg P {tail})",
		                [f"(unless R {fail})",
		                 "(setq Tag (car R)  Used (cdr R))"]),
		          spelled(tag_varint, "Tag", "Used")]
	else:
		width = (placement.tlv_tag_bits + 7) // BITS_PER_BYTE
		read = number(width)
		if read is None:
			return None
		lines += [f"(when (< (- Len P) {width}) {fail})",
		          f"(setq Tag {read}  Used {width})"]
	if grammar.end is not None:
		lines.append(f"(when (= Tag {grammar.end}) (throw '{local} T))")
	lines.append("(inc 'P Used)")
	# The parts, as Python's item holds them: decoded from the tag as they
	# stand, and carried ones from the item before, `nonneg` of bounded
	# leaves, starting at 0.
	parts = {"tag": "Tag"}
	for index, part in enumerate(grammar.tag_decode):
		if part.value is None or not _plain(part.value):
			return None
		said = _size(prefix, struct, part.value, {"tag": "Tag"}, "0",
		             constants, place=True)
		if said is None:
			return None
		parts[part.name] = f"Part_{index}"
		lines.append(f"(setq Part_{index} {said})")
	# A part whose value is read on after the tag, in the order stated.
	arms: list[str] = []
	for name, cases in grammar.extend:
		arms = []
		for label, wide, bias in cases:
			read = number(wide)
			if read is None:
				return None
			arms.append(f"\t((= {parts[name]} {label})\n"
			            f"\t\t(when (< (- Len P) {wide}) {fail})\n"
			            f"\t\t(setq {parts[name]} (+ {bias} {read}))\n"
			            f"\t\t(inc 'P {wide}) )")
		lines.append("(cond\n" + "\n".join(arms) + " )")
	decoded = dict(parts)
	carried: list[tuple[str, str]] = []
	for index, part in enumerate(grammar.tag_running):
		if part.value is None or not _plain(part.value):
			return None
		said = _size(prefix, struct, part.value,
		             {**decoded, "previous": f"Run_{index}"}, "0", constants)
		if said is None:
			return None
		carried.append((f"Run_{index}", f"(min {0xFFFFFFFF} {said})"))
		parts[part.name] = f"Next_{index}"

	def prefixed(length_type: str | None) -> list[str] | None:
		"""`prefixed(T)`: a length in T, then that many bytes."""
		found = varint_at(length_type or "u8")
		if found is not None:
			_, family, tail = found
			return held(f"(let R ({prefix}_vi_{family} Msg P {tail})",
			            [f"(unless R {fail})",
			             "(setq Size (car R))",
			             "(inc 'P (cdr R))",
			             f"(when (> Size (- Len P)) {fail})",
			             spelled(found, "Size", "(cdr R)")])
		scalar = lookup(length_type or "u8")
		if scalar is None or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT):
			return None
		width = (scalar.bits + 7) // BITS_PER_BYTE
		read = number(width)
		if read is None:
			return None
		return [f"(when (< (- Len P) {width}) {fail})",
		        f"(setq Size {read})",
		        f"(inc 'P {width})"]

	def rule_lines(rule: ValueRule) -> list[str] | None:
		if rule.kind == "fixed":
			return [f"(setq Size {rule.size})"]
		if rule.kind == "error":
			return [fail]
		if rule.kind == "computed":
			if rule.value is None or not _plain(rule.value):
				return None
			said = _size(prefix, struct, rule.value, decoded, "0", constants)
			return None if said is None else [f"(setq Size (min {0xFFFFFFFF} {said}))"]
		if rule.kind == "self_delimiting":
			if tag_varint is None:
				return None
			_, family, tail = tag_varint
			return held(f"(let R ({prefix}_vi_{family} Msg P {tail})",
			            [f"(unless R {fail})",
			             spelled(tag_varint, "(car R)", "(cdr R)"),
			             "(setq Size (cdr R))"])
		return prefixed(rule.length_type)

	if grammar.selector is None:
		sized = prefixed(grammar.length_type)
		if sized is None:
			return None
		lines += sized
	else:
		chosen = parts.get(grammar.selector)
		if chosen is None or chosen.startswith("Next_"):
			return None
		arms = []
		for rule in grammar.rules:
			if rule.label is None:
				continue
			body = rule_lines(rule)
			if body is None:
				return None
			arms.append(f"\t((= {chosen} {rule.label})\n\t\t"
			            + "\n\t\t".join(one for one in body if one) + " )")
		default = next((rule for rule in grammar.rules if rule.label is None),
		               None)
		body = rule_lines(default) if default is not None else [fail]
		if body is None:
			return None
		arms.append("\t(T\n\t\t" + "\n\t\t".join(one for one in body if one) + " )")
		lines.append("(cond\n" + "\n".join(arms) + " )")
	lines.append(f"(when (> Size (- Len P)) {fail})")
	for name, value in carried:
		lines.append(f"(setq {name.replace('Run_', 'Next_')} {value})")
	keyed = parts.get(grammar.identity or "", "Tag") if grammar.identity \
		else "Tag"
	walk, lines = lines, []
	admitted = tlv_admitted_tags(placement)
	if admitted is not None:
		lines.append(f"(unless (member {keyed} '({' '.join(map(str, admitted))})) {fail})")
	single = tlv_single_tags(placement)
	if single:
		lines.append(f"(when (member {keyed} '({' '.join(map(str, single))}))"
		             f" (when (member {keyed} Seen) {fail}) (push 'Seen {keyed}))")
	if placement.tlv_ordered:
		lines.append(f"(when (< {keyed} Last) {fail})")
		lines.append(f"(setq Last {keyed})")
	for typed in tlv_typed_tags(schema, placement, structs):
		if typed.most is not None:
			lines.append(f"(when (and (= {keyed} {typed.tag}) (> Size {typed.most})) {fail})")
			continue
		if typed.fills:
			if typed.struct not in validated:
				return None
			# One struct over the whole value, whose frame ends with it.
			wired = ("" if typed.wire is None or grammar.selector is None
			         else f" (= {parts[grammar.selector]} {typed.wire})")
			asked = (f"({prefix}_{typed.struct}_validate"
			         " (head Size (nth Msg (inc P))))")
			if typed.bound is not None:
				# How many messages deep, a name of the cycle's own bound for
				# as long as the one inside is asked (26.1957).
				deep  = f"*{prefix}_{min(known_cycle(structs, typed.struct))}_deep"
				asked = (f"(and (> {typed.bound} (or {deep} 0))"
				         f" (let {deep} (inc (or {deep} 0)) {asked}))")
			lines.append(f"(when (and (= {keyed} {typed.tag}){wired})\n"
			             f"\t(unless {asked} {fail}) )")
			continue
		lines.append(f"(when (and (= {keyed} {typed.tag}) (n0 (% Size {typed.element_bytes}))) {fail})")
		if typed.struct is not None:
			if typed.struct not in validated:
				return None
			lines.append(f"(when (= {keyed} {typed.tag})\n"
			             f"\t(for (K 0 (> Size K) (+ K {typed.element_bytes}))\n"
			             f"\t\t(unless ({prefix}_{typed.struct}_validate Msg (+ P K)) {fail}) ) )")
	held_parts = " ".join(parts[part.name] for part in
	                      (*grammar.tag_decode, *grammar.tag_running))
	kept  = f"(push 'Items (list {keyed} P Size Tag{' ' * bool(held_parts)}{held_parts}))"
	asked_lines = [one.replace("\n", "\n\t") for one in lines]
	lines = [*walk, f"(if Each\n\t{kept}\n\t" + "\n\t".join(asked_lines) + " )"
	         if lines else f"(when Each {kept})", "(inc 'P Size)"]
	for name, _ in carried:
		lines.append(f"(setq {name} {name.replace('Run_', 'Next_')})")
	symbols = ["Tag", "Used", "Size",
	           *(f"Part_{index}" for index in range(len(grammar.tag_decode))),
	           *(f"Next_{index}" for index in range(len(carried)))]
	state = " ".join([f"P (+ At {at})", *(f"{name} 0" for name, _ in carried),
	                  "Seen NIL", "Last 0"])
	walked = "\n".join("\t\t\t\t\t" + line.replace("\n", "\n\t\t\t\t\t")
	                   for line in lines if line)
	ends = ("" if grammar.end is None else _tlv_len(
		local, at, grammar.end,
		f"(car ({prefix}_vi_{tag_varint[1]} Msg End {tag_varint[2]}))"
		if tag_varint is not None else
		(number((placement.tlv_tag_bits or 8) // BITS_PER_BYTE) or "")
		.replace(" P ", " End "),
		f"(cdr ({prefix}_vi_{tag_varint[1]} Msg End {tag_varint[2]}))"
		if tag_varint is not None
		else str((placement.tlv_tag_bits or 8) // BITS_PER_BYTE)))
	return (f"# {placement.path}: a tlv region from {at} to the frame's end"
	        + (f" or its end tag {grammar.end}" if ends else "")
	        + ", T where every item is whole and admitted and the last ends"
	        " there\n"
	        f"(de {local}:whole (Msg At Each)\n"
	        f"\t(default At 0)\n"
	        f"\t(let (Len (length Msg)  {state})\n"
	        f"\t\t(catch '{local}\n"
	        f"\t\t\t(loop\n"
	        f"\t\t\t\t(T (>= P Len) T)\n"
	        f"\t\t\t\t(let ({' '.join(f'{one} 0' for one in symbols)})\n"
	        f"{walked} ) ) ) ) )\n"
	        + _tlv_items(prefix, placement, local, schema, structs,
	                     None if tag_varint is None else tag_varint[0],
	                     families) + ends)


def _tlv_len(local: str, at: str, end: int, tag: str, used: str) -> str:
	"""How many bytes a region with an `end` tag takes: to the end of that
	tag, or of the frame where it is not there, as Python's `_len` says."""
	return (f"\n# How many bytes it takes, the end tag {end} with it\n"
	        f"(de {local}:len (Msg At)\n"
	        "\t(default At 0)\n"
	        f"\t(let (Len (length Msg)  Begin (+ At {at})  End Begin)\n"
	        f"\t\t(for I ({local} Msg At)\n"
	        "\t\t\t(setq End (+ (cadr I) (caddr I))) )\n"
	        "\t\t(cond\n"
	        "\t\t\t((> Begin Len) 0)\n"
	        f"\t\t\t((and (> Len End) (= {end} {tag}))\n"
	        f"\t\t\t\t(- (+ End {used}) Begin) )\n"
	        "\t\t\t(T (- Len Begin)) ) ) )")


def _tlv_items(prefix: str, placement: Placement, local: str,
		schema: ast.Schema, structs: dict[str, ResolvedStruct],
		tag_varint: ast.VarintDecl | None, families: set[str]) -> str:
	"""The region's getters: its items, and for each `known` name the values
	of the items of it, read as `situc.tlv_read` says every language reads
	them (26.1961)."""
	grammar = placement.tlv_grammar
	assert grammar is not None
	names = [part.name for part in (*grammar.tag_decode, *grammar.tag_running)]
	out = [f"# {placement.path}, item by item: a list of (KEY AT SIZE"
	       f" {' '.join(['TAG', *(one.upper() for one in names)])}), AT where"
	       " the value begins and\n# SIZE its bytes, as far as the items are"
	       " whole.\n"
	       f"(de {local} (Msg At)\n"
	       "\t(default At 0)\n"
	       "\t(let Items NIL\n"
	       f"\t\t({local}:whole Msg At T)\n"
	       "\t\t(flip Items) ) )"]
	reads = {held.known.name: held for held in tlv_read.typed_reads(
		placement, schema, structs, tag_varint)}
	order = _order(placement)

	def number(at: str, width: str, scalar: ScalarType) -> str | None:
		if width != "1" and order not in ("big", "little"):
			return None
		read = (f"({prefix}_read_{'le' if order == 'little' else 'be'}"
		        f" Msg {at} {width})")
		return (f"({prefix}_signed {read} {width})" if scalar.signed else read)

	for known in grammar.known:
		held  = reads.get(known.name)
		body  = None if held is None else _tlv_value(prefix, held, number,
		                                             families)
		said  = (f"each a {known.type_name}" if body is not None
		         else "each its bytes")
		if body is None:
			body = "(link (head Size (nth Msg (inc P))))"
		asked = f"(= {known.tag} (car I))"
		if held is not None and held.wires is not None:
			where = 4 if grammar.selector not in names \
				else 5 + names.index(grammar.selector)
			wires = " ".join(map(str, held.wires))
			inner = body.replace("\n", "\n\t")
			body  = (f"(ifn (member (get I {where}) '({wires}))\n"
			         f"\t(link NIL)\n\t{inner} )")
		called = c_name(known.name)
		called = f"{called}_" if called in ("whole", "len") else called
		out.append(
			f"# {placement.path}: the values of `{known.name}`, tag"
			f" {known.tag}, {said}, NIL for one that is not\n"
			f"(de {local}:{called} (Msg At)\n"
			"\t(default At 0)\n"
			"\t(make\n"
			f"\t\t(for I ({local} Msg At)\n"
			f"\t\t\t(when {asked}\n"
			"\t\t\t\t(let (P (cadr I)  Size (caddr I))\n"
			"\t\t\t\t\t" + body.replace("\n", "\n\t\t\t\t\t") + " ) ) ) ) )")
	return "\n".join([*out, *_tlv_writes(prefix, placement, local, schema,
	                                     structs, tag_varint, families)])


def _tlv_puts(prefix: str, declared: ast.VarintDecl, value: str,
		families: set[str]) -> str | None:
	"""`value` spelled in `declared`, or None for one nothing here writes."""
	name, tail = varint.family(declared)
	if name not in varint.PUT:
		return None
	families |= {name, f"{name}:put"}
	return f"({prefix}_vi_{name}:put {value} {tail})"


def _tlv_writes(prefix: str, placement: Placement, local: str,
		schema: ast.Schema, structs: dict[str, ResolvedStruct],
		tag_varint: ast.VarintDecl | None, families: set[str]) -> list[str]:
	"""`:write`, one item from its parts and its value's bytes, and for a
	`known` name `:write_NAME` from the bytes and `:put_NAME` from the value,
	as `situc.tlv_write` says every language writes them: a list, so items
	appended are the region a builder takes (26.1961)."""
	grammar = placement.tlv_grammar
	assert grammar is not None
	why = tlv_write.writer_refusal(placement, grammar, tag_varint)
	if why is not None:
		return [f"# No {local}:write: {why}."]
	width    = tlv_write.tag_bits(placement, tag_varint)
	found, _ = tlv_write.components(grammar, width)
	plans    = {one.part: one for one in
	            tlv_write.extensions(grammar, found, width)}
	order    = "le" if _order(placement) == "little" else "be"
	struct   = structs[placement.path.split(".")[0]]
	varints  = {one.name: one for one in schema.varints()}
	handed   = {one.name: f"Arg_{one.name}" for one in found}

	def part(expr: ast.Expr | None) -> str | None:
		return None if expr is None else _size(
			prefix, struct, expr, {"tag": "Tag"}, "0", {}, place=True)

	def length(name: str | None) -> str | None:
		"""Sets Pre to the value's length in `name`, or is NIL."""
		declared = varints.get(name or "u8")
		if declared is not None:
			spelled = _tlv_puts(prefix, declared, "Size", families)
			return None if spelled is None else (
				f"(and (>= {(1 << declared.max_bits) - 1} Size)"
				f" (setq Pre {spelled}))")
		scalar = lookup(name or "u8")
		if scalar is None:
			return None
		wide = (scalar.bits + 7) // BITS_PER_BYTE
		return (f"(and (>= {(1 << (8 * wide)) - 1} Size)"
		        f" (setq Pre ({prefix}_write_{order} Size {wide})))")

	def asks(rule: ValueRule) -> str | None:
		if rule.kind == "error":
			return "NIL"
		if rule.kind == "fixed":
			return f"(= {rule.size} Size)"
		if rule.kind == "self_delimiting" and tag_varint is not None:
			name, tail = varint.family(tag_varint)
			return f"(= Size (cdr ({prefix}_vi_{name} Value 0 {tail})))"
		if rule.kind == "computed" and rule.value is not None:
			said = _size(prefix, struct, rule.value,
			             {**leaves, "tag": "Tag"}, "0", {})
			return None if said is None else f"(= Size {said})"
		return length(rule.length_type)

	unwritten = [f"# No {local}:write: a varint here is of an encoding"
	             " PicoLisp does not write."]
	lets, steps = [], []
	inner = dict(handed)
	for index, one in enumerate(found):
		arg = handed[one.name]
		steps.append(f"(num? {arg}) (<= 0 {arg} {0xFFFFFFFF})"
		             if grammar.tag_decode else
		             f"(num? {arg}) (ge0 {arg})")
		plan = plans.get(one.name)
		if plan is None:
			continue
		inner[one.name] = f"In_{index}"
		lets.append(f"In_{index} {arg}  Ext_{index} NIL")
		taken = " ".join(map(str, plan.labels))
		cases = " ".join(
			f"((<= {bias} {arg} {bias + (1 << 8 * wide) - 1})"
			f" (setq In_{index} {label} Ext_{index}"
			f" ({prefix}_write_{order} (- {arg} {bias}) {wide})) T)"
			for label, wide, bias in plan.cases)
		steps.append(f"(cond ((and (> {plan.direct} {arg})"
		             f" (not (member {arg} '({taken})))) T) {cases})")
	composed = " ".join(f"(>> {-one.shift} {inner[one.name]})" if one.shift
	                    else inner[one.name] for one in found)
	steps.append(f"(setq Tag (+ {composed}))")
	steps.append(f"(>= {(1 << width) - 1} Tag)")
	leaves = dict(handed)
	for decoded in grammar.tag_decode:
		said = part(decoded.value)
		if said is None:
			return unwritten
		if decoded.name in handed:
			steps.append(f"(= {inner[decoded.name]} {said})")
		else:
			leaves[decoded.name] = said
	if grammar.selector is None:
		asked = length(grammar.length_type)
	else:
		chosen = leaves.get(grammar.selector, "Tag")
		arms   = []
		for rule in sorted(grammar.rules, key=lambda one: one.label is None):
			said = asks(rule)
			if said is None:
				return unwritten
			arms.append(f"\n\t\t\t\t(T {said})" if rule.label is None else
			            f"\n\t\t\t\t((= {chosen} {rule.label}) {said})")
		asked = "(cond" + "".join(arms) + " )"
	tag = (f"({prefix}_write_{order} Tag {(width + 7) // BITS_PER_BYTE})"
	       if tag_varint is None or placement.tlv_tag_bits is not None else
	       _tlv_puts(prefix, tag_varint, "Tag", families))
	if asked is None or tag is None:
		return unwritten
	steps.append(asked)
	after = " ".join(f"Ext_{index}" for index, one in enumerate(found)
	                 if one.name in plans)
	params = " ".join(handed[one.name] for one in found)
	out = [
		f"# One item of {placement.path}, its tag made of its parts and its"
		" value's bytes\n# behind it, or NIL where a part does not fit its"
		" bits or the value its rule.\n"
		f"(de {local}:write ({params} Value)\n"
		f"\t(let ({'  '.join([*lets, 'Tag 0  Pre NIL  Size (length Value)'])})\n"
		"\t\t(and\n\t\t\t" + "\n\t\t\t".join(steps) + "\n"
		f"\t\t\t(append {tag}{' ' * bool(after)}{after} Pre Value) ) ) )"]
	for name, values in tlv_write.named(grammar, found):
		out.append(f"(de {local}:write_{c_name(name)} (Value)\n"
		           f"\t({local}:write {' '.join(map(str, values))} Value) )")
	for one_write in tlv_write.typed(placement, schema, structs, tag_varint):
		spelled = _tlv_spells(prefix, one_write.held, order, families)
		if spelled is None:
			continue
		held       = one_write.held
		fits, made = spelled
		called     = c_name(held.known.name)
		out.append(
			f"# `{held.known.name}` from "
			+ (f"a list of its values, each a {held.known.type_name}"
			   if held.run else f"its value, a {held.known.type_name}") + "\n"
			f"(de {local}:put_{called} ({'Values' if held.run else 'V'})\n"
			+ (f"\t(and\n\t\t(fully '((V) {fits}) Values)\n"
			   f"\t\t({local}:write_{called} (mapcan '((V) {made}) Values)) ) )"
			   if held.run else
			   f"\t(and {fits}\n\t\t({local}:write_{called} {made}) ) )"))
	return out


def _tlv_spells(prefix: str, held: tlv_read.TypedRead, order: str,
		families: set[str]) -> tuple[str, str] | None:
	"""What V is held to, and its bytes; None for a type PicoLisp has no
	number for."""
	scalar, declared = held.scalar, held.varint
	if scalar is not None and scalar.kind not in (ScalarKind.UINT,
	                                              ScalarKind.SINT):
		return None
	zigzag = declared is not None \
		and declared.transform is ast.VarintTransform.ZIGZAG
	bits   = scalar.bits if scalar is not None else 64
	low    = -(1 << (bits - 1)) if zigzag or scalar is not None \
		and scalar.signed else 0
	high   = low + (1 << bits) - 1
	if declared is not None and declared.max_bits < 64:
		most = (1 << declared.max_bits) - 1
		low, high = ((-(most + 1) // 2, most // 2) if zigzag
		             else (low, min(high, most)))
	fits = f"(num? V) (<= {low} V {high})"
	if held.run:
		fits = f"(and {fits})"
	if declared is not None:
		sleb  = declared.encoding is ast.VarintEncoding.SLEB128
		value = ("V" if sleb or not low else
		         "(if (lt0 V) (dec (* -2 V)) (* 2 V))" if zigzag else
		         f"(if (lt0 V) (+ V {1 << 64}) V)")
		made  = _tlv_puts(prefix, declared, value, families)
		return None if made is None else (fits, made)
	if held.element == "number":
		return fits, (f"(let N 0 (while (gt0 (>> (* 8 N) V)) (inc 'N))"
		              f" (and (gt0 N) ({prefix}_write_{order} V N)))")
	return fits, f"({prefix}_write_{order} V {held.width})"


def _tlv_value(prefix: str, held: tlv_read.TypedRead,
		number: Callable[[str, str, ScalarType], str | None],
		families: set[str]) -> str | None:
	"""What `make` links for one item whose value is of SIZE bytes at P: the
	value, or each of a run of them, and NIL where the bytes are none. None
	for a type PicoLisp has no number for, a float."""
	scalar = held.scalar
	if scalar is not None and (
			scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT)
			or scalar.is_bcd or scalar.bits % BITS_PER_BYTE):
		return None
	if held.element == "varint":
		assert held.varint is not None
		family, tail = varint.family(held.varint)
		families.add(family)
		value = "(car R)"
		if held.varint.transform is ast.VarintTransform.ZIGZAG \
				and family != "sleb":
			value = "(if (bit? 1 (car R)) (- -1 (>> 1 (car R))) (>> 1 (car R)))"
		if scalar is not None:
			value = f"(& {(1 << scalar.bits) - 1} {value})"
			if scalar.signed:
				value = f"({prefix}_signed {value} {scalar.bits // 8})"
		spelled = (f" (= (cdr R) ({prefix}_vi_{family}:len (car R) {tail}))"
		           if held.varint.minimal else "")
		read = f"({prefix}_vi_{family} Msg P {tail})"
		if not held.run:
			return (f"(let R {read}\n"
			        f"\t(link (and R (= Size (cdr R)){spelled} {value})) )")
		return ("(let End (+ P Size)\n"
		        "\t(while (> End P)\n"
		        f"\t\t(let R {read}\n"
		        f"\t\t\t(ifn (and R (>= End (+ P (cdr R))){spelled})\n"
		        "\t\t\t\t(prog (link NIL) (setq P End))\n"
		        f"\t\t\t\t(link {value})\n"
		        "\t\t\t\t(inc 'P (cdr R)) ) ) ) )")
	if held.element == "number":
		assert scalar is not None
		read_as = number("P", "Size", scalar)
		return None if read_as is None else (
			f"(link (cond ((=0 Size) 0) ((>= {held.width} Size) {read_as})))")
	one = ("(head {size} (nth Msg (inc P)))" if held.element == "struct"
	       else None)
	if one is None:
		assert scalar is not None
		one = number("P", str(held.width), scalar)
		if one is None:
			return None
	if not held.run:
		asks = ">=" if held.element == "struct" and held.fills else "="
		return (f"(link (and ({asks} Size {held.width})"
		        f" {one.format(size='Size')}))")
	return ("(let End (+ P Size)\n"
	        "\t(while (> End P)\n"
	        f"\t\t(link (and (>= End (+ P {held.width}))"
	        f" {one.format(size=held.width)}))\n"
	        f"\t\t(inc 'P {held.width}) ) )")


def _size(prefix: str, struct: ResolvedStruct, expr: ast.Expr,
		read: Mapping[str, str], at: str, constants: dict[str, int],
		place: bool = False, index: bool = False) -> str | None:
	"""A size's arithmetic as PicoLisp, every member it reads held to
	`LEAF_MAX` as in the other backends, or None where it reads one this
	slice does not or uses an operator it has not. A `place` in the message
	is the members' own values and may be below zero, which whoever reads
	there refuses, as in the others (26.1586); an `index` is held as a size's
	members are, and may be below zero too (26.1895).

	A mask, a shift right, a quotient or a remainder is worked out of its
	members' own values and held once (26.1913), as `names.guard_divisions`
	has it for the others."""
	def holds(node: ast.Expr, bare: bool) -> str | None:
		"""A comparison, `&&`, `||` or `!` as PicoLisp's truth, None where
		`node` is none of them or reads what this does not."""
		if isinstance(node, ast.Binary) and node.op in COMPARED:
			left, right = go(node.left, bare), go(node.right, bare)
			return None if left is None or right is None else \
				f"({COMPARED[node.op]} {left} {right})"
		if isinstance(node, ast.Binary) and node.op in ("&&", "||"):
			held = [holds(one, bare) if is_truth(one) else whole(one, bare)
			        for one in (node.left, node.right)]
			return None if None in held else \
				f"({'and' if node.op == '&&' else 'or'} {held[0]} {held[1]})"
		if isinstance(node, ast.Unary) and node.op == "!":
			inner = (holds(node.operand, bare) if is_truth(node.operand)
			         else whole(node.operand, bare))
			return None if inner is None else f"(not {inner})"
		return None

	def whole(node: ast.Expr, bare: bool) -> str | None:
		held = go(node, bare)
		return None if held is None else f"(n0 {held})"

	def go(node: ast.Expr, bare: bool = False) -> str | None:
		if not bare and not place and read_whole(node, constants):
			value = go(node, True)
			return None if value is None else \
				f"(max {-most} (min {most} {value}))"
		if isinstance(node, ast.IntLiteral):
			return str(node.value)
		if isinstance(node, ast.Call) and node.name == ast.EACH:
			return "Nth"
		if isinstance(node, ast.Remaining):
			return f"(max 0 (- (length Msg) At {at}))"
		if isinstance(node, (ast.NameRef, ast.Access)):
			name = expr_to_source(node)
			if name in read:
				return read[name] if place or bare else \
					f"(max {-most} (min {most} {read[name]}))"
			return str(constants[name]) if name in constants else None
		# A comparison is 1 or 0, `u8 more[flags > 1]` an optional member's
		# usual spelling (26.1981).
		truth = holds(node, bare)
		if truth is not None:
			return f"(if {truth} 1 0)"
		if isinstance(node, ast.Unary) and node.op == "-":
			below = go(node.operand, bare)
			return None if below is None else f"(- {below})"
		if isinstance(node, ast.Unary) and node.op == "~":
			turned = go(node.operand, bare)
			return None if turned is None else f"(- (+ {turned} 1))"
		if isinstance(node, ast.Binary):
			left, right = go(node.left, bare), go(node.right, bare)
			if left is None or right is None:
				return None
			# A divisor that is not a constant is 0 where the bytes say
			# so, before anything has validated them: PicoLisp's `/` by
			# zero is an error, where the walkers answer 0 (26.1581).
			if node.op in ("/", "%") \
					and not isinstance(node.right, ast.IntLiteral):
				return (f"(let D {right} (if (=0 D) 0"
				        f" ({OPERATORS[node.op]} {left} D)))")
			if node.op in ("&", "|", "^") and any(
					_may_be_negative(struct, one)
					for one in (node.left, node.right)):
				return f"({prefix}_bitwise '{OPERATORS[node.op]} {left} {right})"
			if node.op in OPERATORS:
				return f"({OPERATORS[node.op]} {left} {right})"
			if node.op in ("<<", ">>") and isinstance(node.right,
			                                          ast.IntLiteral):
				by = node.right.value
				return f"(>> {by if node.op == '>>' else -by} {left})"
			# By a field: 0 where the amount is 64 or more or below zero, as
			# the walkers' programs answer (26.1639). GIF's colour table
			# counts `local_table * (2 << table_size)`.
			if node.op in ("<<", ">>"):
				shift = "D" if node.op == ">>" else "(- D)"
				return (f"(let D {right} (if (and (>= D 0) (> 64 D))"
				        f" (>> {shift} {left}) 0))")
			return None
		# `sum(run)` of a run of bytes of this struct, by its getter: Ogg's
		# body is `sum(lacing)` bytes (26.1639).
		if isinstance(node, ast.Call) and node.name == "sum" \
				and len(node.args) == 1 \
				and isinstance(node.args[0], (ast.NameRef, ast.Access)):
			run = expr_to_source(node.args[0]).rpartition(".")[2]
			held = next((one for one in struct.layout.placements
			             if one.path == f"{struct.name}.{run}"), None)
			if held is None or held.scalar is None or held.scalar.bits != 8 \
					or summed_width(held) != 1 or held.offset_bits is None:
				return _summed(prefix, struct, held, read)
			return f"(apply + ({prefix}_{struct.name}_{run} Msg At) 0)"
		# How many bits of a member are set: a presence mask's count.
		if isinstance(node, ast.Call) and node.name == "popcount" \
				and len(node.args) == 1:
			name = expr_to_source(node.args[0])
			return None if name not in read else (
				f"(let (N (abs {read[name]}) C 0)"
				" (while (gt0 N) (inc 'C (& N 1)) (setq N (>> 1 N))) C)")
		# One number of a table, whose first is 1 to `get` (26.2038).
		if isinstance(node, ast.Call) and node.name == ast.LOOKUP:
			index = go(node.args[0], bare)
			return None if index is None else _looked_up(node, index)
		if isinstance(node, ast.Call) and node.name == ast.ELEMENT:
			value = _element(prefix, struct, node, read, constants)
			return value if value is None or place or bare else \
				f"(max {-LEAF_MAX} (min {LEAF_MAX} {value}))"
		if isinstance(node, ast.Call) and node.name in ("min", "max",
		                                                "align_up"):
			args = [go(arg, bare) for arg in node.args]
			if any(arg is None for arg in args):
				return None
			if node.name != "align_up":
				return f"({node.name} {args[0]} {args[1]})"
			return f"(* {args[1]} (/ (+ {args[0]} {args[1]} -1) {args[1]}))"
		return None

	# And the whole of it, where holding a member would change what it says
	# (26.1996).
	whole_as = None if place else exact.taken_whole(
		expr, struct, _structs, constants)
	most     = (1 << whole_as[1]) - 1 if whole_as and whole_as[1] else LEAF_MAX
	found    = go(expr, whole_as is not None and not whole_as[1])
	if found is None or place or index:
		return found
	# No more than a count is elsewhere, where it can be (26.2023): REACH
	# adds what is taken away too, so a few leaves are let be.
	_, reach = exact.held_products(expr, struct, constants, most
	                               if whole_as is None or whole_as[1]
	                               else (1 << 64) - 1)
	return f"(max 0 {found})" if reach < 1 << 34 \
		else f"(max 0 (min 4294967295 {found}))"


def _may_be_negative(struct: ResolvedStruct, node: ast.Expr) -> bool:
	"""Whether `node` reads a signed field, or takes something away: what is
	left of a size is not below zero."""
	if isinstance(node, ast.Unary):
		return node.op in ("-", "~") or _may_be_negative(struct, node.operand)
	if isinstance(node, ast.Binary):
		return node.op == "-" or any(_may_be_negative(struct, one)
		                             for one in (node.left, node.right))
	return any(held.scalar is not None and held.scalar.signed
	           or held.varint_signed for held in
	           traverse.fields_named(struct, expr_to_source(node)))


def _element(prefix: str, struct: ResolvedStruct, call: ast.Call,
		read: Mapping[str, str], constants: dict[str, int]) -> str | None:
	"""One element of a run, `table[k].length` (26.1895), where the run is at
	an offset the schema says and a constant or a size read here counts it:
	0 where the run or the message has no such element."""
	held = elements.of_text(expr_to_source(call, explicit=True), struct.name,
	                        _structs)
	run  = held.run
	if run.offset_bits is None or run.offset_bits % BITS_PER_BYTE \
			or held.through:		# or a nested struct's (26.1939)
		return None
	start = run.offset_bits // BITS_PER_BYTE
	end   = "(length Msg)"
	index: str | None = "0"
	if held.arm is not None:
		# A run of the one arm chosen, within the variant's stated size
		# (26.1896).
		count = _arm_count(prefix, struct, held, read, constants)
		if run.size_expr is not None:
			room = _size(prefix, struct,
			             ast.with_elements(parsed(run.size_expr)), read, "0",
			             constants)
			if room is None:
				return None
			end = f"(min (length Msg) (+ O {room}))"
	else:
		index = _size(prefix, struct, ast.element_parts(call)[1], read, "0",
		              constants, index=True)
		count = (str(run.array_count) if run.array_count is not None else
		         None if run.length_ast is None else
		         _size(prefix, struct, run.length_ast, read, "0", constants))
	if index is None or count is None:
		return None
	value = (f"({prefix}_read_{'be' if held.big else 'le'} Msg"
	         f" (+ O (* K {held.stride}) {held.first}) {held.width})")
	if held.shift:
		value = f"(>> {held.shift} {value})"
	if not held.whole:
		value = f"(& {value} {(1 << held.bits) - 1})"
	if held.signed:
		value = f"({prefix}_signed_bits {value} {held.bits})"
	return (f"(let (N {count} K {index} O (+ At {start}))"
	        f" (if (and (ge0 K) (> N K)"
	        f" (>= (- {end} O) (* (inc K) {held.stride})))"
	        f" {value} 0))")


def _arm_count(prefix: str, struct: ResolvedStruct,
		held: "elements.ElementRead", read: Mapping[str, str],
		constants: dict[str, int]) -> str | None:
	"""1 where the variant chose the arm `held` is of, and 0 elsewhere."""
	assert held.arm is not None
	ask = _switched(prefix, struct, held.run.discriminant or "", read, "0",
	                constants)
	if ask is None:
		return None
	if held.arm.value is not None:
		return f"(if (= {ask} {held.arm.value}) 1 0)"
	named = [str(arm.value) for arm in held.run.arm_cases
	         if arm.value is not None]
	return f"(if (member {ask} '({' '.join(named)})) 0 1)" if named else "1"


def _summed(prefix: str, struct: ResolvedStruct, held: Placement | None,
		read: Mapping[str, str]) -> str | None:
	"""`sum(run)` of numbers wider than a byte at an offset the schema says,
	as many as a member counts: those the frame holds, and no more than 32
	bits, as every reader's `sum_run` has it."""
	width = summed_width(held) if held is not None else None
	if held is None or width is None or held.scalar is None \
			or held.scalar.signed or held.offset_bits is None \
			or held.offset_bits % BITS_PER_BYTE \
			or held.sized_by not in read \
			or _order(held) not in ("big", "little"):
		return None
	order = "le" if _order(held) == "little" else "be"
	at    = held.offset_bits // BITS_PER_BYTE
	return (f"(let (S 0 O (+ At {at})) (do (max 0 (min"
	        f" {read[held.sized_by or '']} (/ (max 0 (- (length Msg) O)) {width})))"
	        f" (inc 'S ({prefix}_read_{order} Msg O {width})) (inc 'O {width}))"
	        f" (min S {0xFFFFFFFF}))")


def _placed(prefix: str, struct: ResolvedStruct, placement: Placement,
		structs: dict[str, ResolvedStruct], extents: set[str],
		validated: set[str], read: Mapping[str, str],
		constants: dict[str, int]) -> tuple[str, str | None] | None:
	"""A member the message puts elsewhere, `at` an offset from the message's
	start: ZIP's directory, GPT's table, a bitmap's pixels (26.1586).

	A struct is its offset, where the message holds all it says it is, and a
	run its bytes; NIL where it does not reach, as the others raise. Beside
	it `:place`, where it is said to stand whatever is there, and of a struct
	taking arguments `:args`, what this one hands it, for its functions to be
	applied to. With `validate`'s question of it, empty for a run, which may
	stand anywhere the place admits in a valid message, and None where it is
	more than this asks; and None for a member this does not reach."""
	if placement.located_ast is None or placement.kind != "field" \
			or placement.codec is not None or placement.since is not None \
			or placement.delimiters or placement.repeat_while is not None \
			or placement.skip or placement.peek or placement.attrs:
		return None
	# A place read from behind a run the data sizes is no place where the
	# frame ends first, which the others ask and a getter's 0 does not say.
	# A parameter is in no frame and has no offset: it is `Arg_` and its
	# name, a holder's start among them (26.1601).
	if any(named.scalar is not None and named.offset_bits is None
	       and not named.parameter
	       for named in fields_named(struct, placement.located or "")):
		return None
	place = _size(prefix, struct, placement.located_ast, read, "0",
	              constants, place=True)
	if place is None:
		return None
	# Counted from this struct's start, which is `At` (26.1600).
	if placement.located_from_self:
		place = f"(+ At {place})"
	local = _member(prefix, struct.name, placement.name)
	where = (f"(de {local}:place (Msg At)\n\t(default At 0)\n"
	         f"\t{place} )\n")
	inner = structs.get(placement.type_name or "")
	if inner is None:
		if placement.scalar is None or placement.scalar.bits != 8 \
				or placement.scalar.kind is not ScalarKind.UINT:
			return None
		# `[remaining]` is what the MESSAGE has from there, not this struct's
		# frame (26.1596); inside arithmetic it is not read here.
		rest = placement.sized_by == "remaining"
		if rest and (placement.tail_bytes or placement.tail_ast is not None) \
				or not rest and placement.length_ast is not None \
				and "remaining" in expr_to_source(placement.length_ast):
			return None
		size = ("(max 0 (- (length Msg) O))" if rest else
		        str(placement.array_count)
		        if placement.array_count is not None else
		        _size(prefix, struct, placement.length_ast, read, "0", constants)
		        if placement.length_ast is not None else None)
		if size is None:
			return None
		out = (f"# {placement.path}: bytes the message holds elsewhere\n"
		       + where +
		       f"(de {local}:len (Msg At)\n\t(default At 0)\n"
		       f"\t(let (O ({local}:place Msg At)  N {size})\n"
		       f"\t\t(and (ge0 O) (>= (- (length Msg) O) N) N) ) )\n"
		       f"(de {local} (Msg At)\n\t(default At 0)\n"
		       f"\t(let N ({local}:len Msg At)\n"
		       f"\t\t(and N (head N (nth Msg (inc ({local}:place Msg At))))) ) )")
		return out, ""
	if placement.array_count is not None or placement.sized_by is not None \
			or placement.size_expr is not None:
		return None
	given = _handed(prefix, struct, placement, inner, read, constants)
	if given is None or not (inner.layout.is_fixed_size
	                         or inner.name in extents):
		return None
	handed = f"{local}:args" if given else ""

	def asked(name: str) -> str:
		"""A function of the struct, there, with what it is handed."""
		called = f"{prefix}_{inner.name}{name}"
		return (f"(apply {called} (cons Msg O ({handed} Msg At)))" if handed
		        else f"({called} Msg O)")

	size   = (str(inner.layout.size_bytes) if inner.layout.is_fixed_size
	          else asked(":extent"))
	out = (f"# {placement.path}: a {inner.name} the message holds elsewhere\n"
	       + where
	       + (f"(de {handed} (Msg At)\n\t(default At 0)\n"
	          f"\t(list{given}) )\n" if handed else "")
	       + f"(de {local} (Msg At)\n\t(default At 0)\n"
	       f"\t(let O ({local}:place Msg At)\n"
	       # No shorter than the struct can be, as its extent says, where it
	       # held the rest of the message to that: `u24 m0 [min = 1]; u8
	       # m1[m0]` with `m0` 0 measures 3 where it is at least 4, and the
	       # others refuse it (26.1618). The least the others' view takes,
	       # its layout's, a struct with arguments too: `size_floor` is
	       # 0 for `u8 m0[] until ";"` beside a parameter, its terminator
	       # being no fixed member, where every view asks for the byte.
	       f"\t\t(and (<= 0 O (length Msg))\n"
	       f"\t\t\t(let N {size}\n"
	       f"\t\t\t\t(and (>= (- (length Msg) O) N)"
	       f" (>= N {inner.layout.size_bytes}) O) ) ) ) )")
	return out, (f"(let O ({local} Msg At) (and O {asked('_validate')}))"
	             if inner.name in validated else None)


def _getter(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, marked: Marked | None = None) -> tuple[str, str]:
	"""A getter reading at `at`, an offset in the struct -- a number, or an
	expression over `Msg` and `At` where lengths the data chose come
	first -- and answering 0 where the frame does not hold the whole
	width, as every backend's getter does: never part of a value. And the
	read in it."""
	scalar = placement.scalar
	assert scalar is not None
	width = scalar.bits // BITS_PER_BYTE
	order = "le" if _order(placement) == "little" else "be"
	read  = f"({prefix}_read_{order} Msg O {width})"
	if marked is not None:
		# The marker's bytes as they stand, against what says little-endian,
		# as the other four read it: it has to be readable before its own
		# order is known (8.3). It precedes the member, so a frame holding
		# the member holds it.
		little = " ".join(str(one) for one in marked.little)
		said   = marked.argument or \
			f"({prefix}_read_be Msg (+ At {marked.at}) {marked.width})"
		read = (f"(if (member {said} '({little}))"
		        f" ({prefix}_read_le Msg O {width})"
		        f" ({prefix}_read_be Msg O {width}))")
	if scalar.signed:
		read = f"({prefix}_signed {read} {width})"
	value = f"(let O (+ At {at}) (if (>= (- (length Msg) O) {width}) {read} 0))"
	return (f"# {struct.name}.{placement.name}: {placement.type_name} at"
	        f" {at}\n"
	        f"(de {_member(prefix, struct.name, placement.name)} (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t{value} )\n"), value


#: What a `scaled` number may state and still be read here: the whitespace
#: `[trim]` takes and the spelling of its integer part (26.1645).
SCALED_ATTRS = ("trim", "leading_zeros", "minimal")


def _scaled(placement: Placement) -> bool:
	"""Whether a `scaled` number is read here as Python reads it: decimal
	digits in a significand's range, nothing asked of the pair but that it
	parses, and a spelling rule no wider than `digits_minimal`'s. A bound
	on the pair or a sign spelling would be a check this does not make."""
	return placement.scaled and placement.radix == 10 \
		and placement.radix_min is not None \
		and placement.radix_max is not None \
		and not placement.radix_signs \
		and all(attr.name in SCALED_ATTRS for attr in placement.attrs) \
		and spelling_check(placement) in (None, ("digits_minimal", None))


#: What an integer text number may state and still be read here: its
#: spelling, the sign spellings and the padding the runtime's parsers take,
#: the whitespace `[trim]` takes, and the bounds `validate` compares
#: (26.1647).
TEXT_ATTRS = ("minimal", "leading_zeros", "hex_case", "plus_sign",
              "negative_zero", "padded", "trim", *CHECKED)


def _unread_digits(placement: Placement) -> str | None:
	"""Why an integer text number is not read here as Python reads it, or
	None where it is: digits of a plain integer in a radix the runtime's
	parsers know, stating nothing they do not take."""
	scalar = placement.scalar
	if placement.scaled or placement.radix is None:
		return "it is not an integer written in digits"
	if scalar is None or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT) \
			or scalar.is_bcd or scalar.frac_bits:
		return f"`{placement.type_name}` is not a plain integer"
	if not 2 <= placement.radix <= 16 and not placement.is_bytes:
		return f"base {placement.radix} has digits Python's parse does not"
	unknown = sorted({attr.name for attr in placement.attrs}
	                 - set(TEXT_ATTRS)
	                 - ({"endian"} if placement.is_bytes else set()))
	if unknown:
		return f"its digits state [{', '.join(unknown)}], which this does not read"
	return None


def _from_the_top(placement: Placement, digits: str) -> str:
	"""A `number`'s bytes, its high one first."""
	return f"(reverse {digits})" if placement.radix == ast.BYTES_LOW \
		else digits


def _parse_digits(prefix: str, placement: Placement, digits: str) -> str:
	"""The number `digits` spell, NIL where Python's parse raises: the
	runtime function `_uint_parser` or the signed form would pick, over
	the same range (26.1647)."""
	scalar = placement.scalar
	assert scalar is not None and placement.radix is not None
	radix = placement.radix
	if placement.is_bytes:
		return (f"({prefix}_bytes {_from_the_top(placement, digits)}"
		        f" {placement.radix_max}{' T' if scalar.signed else ''})")
	if scalar.signed:
		if placement.radix_signs:
			return (f"({prefix}_int_signs {digits} {radix}"
			        f" {placement.radix_min} {placement.radix_max}"
			        f" {placement.radix_signs})")
		return (f"({prefix}_int {digits} {radix}"
		        f" {placement.radix_min} {placement.radix_max})")
	if placement.radix_padded:
		return (f"({prefix}_uint ({prefix}_padded {digits}) {radix}"
		        f" {placement.radix_max})")
	if placement.radix_signs & 1:
		return f"({prefix}_uint_plus {digits} {radix} {placement.radix_max})"
	return f"({prefix}_uint {digits} {radix} {placement.radix_max})"


def _spelling(prefix: str, placement: Placement, digits: str) -> str | None:
	"""Whether `digits` keep the member's spelling rules, as Python's
	`digits_minimal` or `digits_spelled` asks; None where it states none."""
	check = spelling_check(placement)
	if check is None:
		return None
	if placement.is_bytes:
		return (f"({prefix}_bytes_minimal {_from_the_top(placement, digits)}"
		        + (" T)" if check[0] == "signed_bytes_minimal" else ")"))
	radix = placement.radix or 10
	if check[0] == "digits_minimal":
		return f"({prefix}_spelled {digits} {radix} 3)"
	return f"({prefix}_spelled {digits} {radix} {check[1]} T)"


def _text_bounds(struct: ResolvedStruct, placement: Placement, value: str,
		env: object) -> list[str] | None:
	"""`[must_eq]`, `[min]` and `[max]` of a text number's VALUE, as
	`validate` lines; None where one is not a constant this states."""
	stated = _constraints(struct, placement, env)
	if stated is None:
		return None
	test = {"must_eq": "=", "min": ">=", "max": "<="}
	return [f"\t\t({test[kind]} {value} {bound})" for kind, bound in stated]


def _digits(prefix: str, placement: Placement, length: str, at: str) -> str:
	"""A scanned member's bytes, without what `[trim]` takes."""
	value = f"(head {length} (nth Msg (inc (+ At {at}))))"
	if placement.trimmed:
		value = (f"({prefix}_trim {value}"
		         f" '({' '.join(map(str, placement.trim_set))}))")
	return value


def _scanned(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, digits: bool = False) -> tuple[str, str] | None:
	"""A byte run that ends at a delimiter -- a NUL-ended keyword -- as the
	other backends scan it: at most `min(cap, frame - start)` bytes, the
	content to the earliest delimiter or the whole window, and the next
	member after the delimiter where one was found. None for the shapes
	this slice leaves: quotes, a delimiter not consumed, digits or an
	escape the end may stand in for, and anything skipped. `until " " |
	end` is the same scan, which `validate` does not ask to have found its
	delimiter, as Python's asks nothing of it (26.1674).

	An escape is read as Python's `scan` reads it, of one delimiter: the
	byte after it is content, itself included, so `"x\\"y"` is one
	string. A delimiter `before` rather than `until` is the next member's,
	so the span stops short of it. `[trim]` takes the whitespace at either
	end out of the value and leaves the span as it is (26.1643).

	With DIGITS, a number written in them: where it ends, which is how far
	its struct reaches, and its value where it is read as Python reads it,
	`scaled` (26.1645) or an integer (26.1647)."""
	scalar = placement.scalar
	if not placement.delimiters or placement.kind != "field" \
			or scalar is None \
			or (placement.radix is None if digits else
			    scalar.bits != 8 or placement.type_name != "u8"
			    or placement.element_bits != 8
			    or placement.radix is not None) \
			or placement.delimiter_quote is not None \
			or placement.delimiter_escape is not None \
			and len(placement.delimiters) != 1 \
			or placement.delimiter_or_end \
			and (placement.delimiter_escape is not None or digits) \
			or placement.skip or placement.trimmed and not placement.trim_set \
			or placement.codec or placement.located is not None:
		return None
	local  = f"{_member(prefix, struct.name, placement.name)}"
	window = "(max 0 (- (length Msg) At {at}))".format(at=at)
	if placement.delimiter_cap is not None:
		window = f"(min {placement.delimiter_cap} {window})"
	delims = " ".join("(" + " ".join(str(byte) for byte in one) + ")"
	                  for one in placement.delimiters)
	scan = f"({prefix}_scan Msg (+ At {at}) {window} '({delims}))"
	if placement.delimiter_escape is not None:
		scan = (f"({prefix}_scan_escaped Msg (+ At {at}) {window}"
		        f" '{delims} {placement.delimiter_escape})")
	span = ("(+ (car S) (cdr S))" if placement.delimiter_consumed
	        else "(car S)")
	unread = (None if not digits or _scaled(placement)
	          else _unread_digits(placement))
	if unread is not None:
		return (f"# {placement.path}: digits at {at}, to the first of"
		        f" {list(placement.delimiters)}, which this does not read:"
		        f" {unread}\n"
		        f"(de {local}:scan (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t{scan} )\n"
		        f"(de {local}:span (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t(let S ({local}:scan Msg At) {span}) )"), scan
	if digits and not placement.scaled:
		# The number, NIL where Python's property raises (26.1647). No
		# `:len`, which says a run of bytes.
		held = _digits(prefix, placement,
		               f"(car ({local}:scan Msg At))", at)
		return (f"# {placement.path}: digits at {at}, to the first of"
		        f" {list(placement.delimiters)}, a {placement.type_name}"
		        f" in base {placement.radix}\n"
		        f"(de {local}:scan (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t{scan} )\n"
		        f"(de {local}:span (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t(let S ({local}:scan Msg At) {span}) )\n"
		        f"(de {local} (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t{_parse_digits(prefix, placement, held)} )"), scan
	if digits:
		# An exact decimal, as Python's property answers it: the pair, NIL
		# where the digits do not parse; and the two halves where nothing
		# may fail, 0 there (26.1645). No `:len`, which says a run of bytes.
		held = _digits(prefix, placement,
		               f"(car ({local}:scan Msg At))", at)
		return (f"# {placement.path}: a decimal at {at}, to the first of"
		        f" {list(placement.delimiters)}, as (significand exponent)\n"
		        f"(de {local}:scan (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t{scan} )\n"
		        f"(de {local}:span (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t(let S ({local}:scan Msg At) {span}) )\n"
		        f"(de {local} (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t({prefix}_scaled {held} {placement.radix_min}"
		        f" {placement.radix_max}) )\n"
		        f"(de {local}:significand (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t(or (car ({local} Msg At)) 0) )\n"
		        f"(de {local}:exponent (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t(or (cadr ({local} Msg At)) 0) )"), scan
	value = _digits(prefix, placement, f"({local}:len Msg At)", at)
	return (f"# {placement.path}: bytes at {at}, to the first of"
	        f" {list(placement.delimiters)}\n"
	        f"(de {local}:scan (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t{scan} )\n"
	        f"(de {local}:len (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t(car ({local}:scan Msg At)) )\n"
	        f"(de {local}:span (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t(let S ({local}:scan Msg At) {span}) )\n"
	        f"(de {local} (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t{value} )"), scan


def _tally(prefix: str, struct: ResolvedStruct, placement: Placement,
		inner: ResolvedStruct, read: Mapping[str, str], at: str,
		constants: dict[str, int], held: Mapping[str, str]) -> str | None:
	"""How many elements of a run add up to a number (26.1979)."""
	assert isinstance(placement.size_ast, ast.Call) \
		and placement.tally_ast is not None
	goal = _size(prefix, struct, placement.size_ast.args[0], read, at, constants)
	adds = _truth(placement.tally_ast, held, constants, True, amount=True)
	measured = _measure(prefix, struct, placement, inner, read, constants)
	if goal is None or adds is None or measured is None \
			or traverse.hands_its_index(placement):
		return None
	size = (str(inner.layout.size_bytes) if inner.layout.is_fixed_size
	        else measured)
	return (f"({prefix}_tally Msg (+ At {at}) {goal} {size}"
	        f" '((Msg At) {adds}))")


def _struct_run(prefix: str, struct: ResolvedStruct, placement: Placement,
		read: Mapping[str, str], at: str, names: Names,
		structs: dict[str, ResolvedStruct], extents: set[str],
		constants: dict[str, int],
		places: dict[str, str],
		reads: Mapping[str, Mapping[str, str]]) -> tuple[str, str, str] | None:
	"""A run of structs, counted by a constant, by a member read here or by
	arithmetic over them, each of one size or one that measures itself: `name:count`, and `name:at`, element I's offset -- NIL
	outside the count or where the frame does not hold it, as Python's
	element raises IndexError or BoundsError -- and the element is
	read with its own struct's getters there. With it, how many bytes the
	run takes, for what follows, and what `validate` asks of its elements,
	`%s` standing for the check."""
	inner = structs.get(placement.type_name or "")
	if inner is None or placement.kind != "field" or placement.scalar \
			or not (inner.layout.is_fixed_size and inner.layout.size_bytes
			        or inner.name in extents) or placement.delimiters \
			or placement.repeat_while is not None or placement.codec \
			or placement.located is not None \
			or placement.attrs or placement.sized_by == "remaining" \
			or placement.remaining_cap is not None or placement.tail_bytes \
			or placement.tail_ast is not None:
		return None
	if placement.array_count is not None:
		count = str(placement.array_count)
	elif placement.sized_by is not None and placement.sized_by in read:
		# A member read into a size is held to LEAF_MAX first, as in
		# every backend: gitidx's u32 count past 2^31 - 1 reads as that.
		count = f"(min {LEAF_MAX} {read[placement.sized_by]})"
	elif placement.tally_ast is not None:
		walked = _tally(prefix, struct, placement, inner, read, at, constants,
		                reads.get(inner.name, {}))
		if walked is None:
			return None
		count = walked
	elif placement.size_expr is not None and placement.length_ast is not None:
		sized = _size(prefix, struct, placement.length_ast, read, at, constants)
		if sized is None:
			return None
		count = sized
	else:
		return None
	local = f"{_member(prefix, struct.name, placement.name)}"
	measured = _measure(prefix, struct, placement, inner, read, constants)
	if measured is None:
		return None
	many  = names.name("V", f"(max 0 {count})", f"the count of {placement.name}")
	size  = (str(inner.layout.size_bytes) if inner.layout.is_fixed_size
	         else measured)
	places[placement.name] = f"({prefix}_places Msg (+ At {at}) {many} {size})"
	if traverse.hands_its_index(placement):
		walk = f"({prefix}_indexed Msg (+ At {at}) {many} {size}" + (
			" T)" if traverse.passes_empty(structs, placement) else ")")
		if not inner.layout.is_fixed_size:
			walk = names.name("V", walk, f"the walk of {placement.name}")
			places[placement.name] = f"(car {walk})"
			return (f"# {placement.path}: {placement.type_name}s at {at}, as"
			        f" many as {placement.size_shown or placement.size_expr or placement.sized_by or count}"
			        " says, each measured by its index\n"
			        f"(de {local}:count (Msg At)\n"
			        f"\t(default At 0)\n\t{many} )\n"
			        f"(de {local}:at (Msg At I)\n"
			        f"\t(default At 0)\n"
			        f"\t(and (>= I 0) (get (car {walk}) (inc I))) )\n"
			        f"(de {local}:span (Msg At)\n"
			        f"\t(default At 0)\n"
			        f"\t(- (cadr {walk}) At {at}) )"), (
				f"(- (cadr {walk}) At {at})"), (
				f"(and (caddr {walk}) {_all_of(chr(39) + '%s', walk)})")
	if not inner.layout.is_fixed_size:
		walk = f"({prefix}_walk Msg (+ At {at}) {many}" \
			f" {measured}"
		same = " T" if traverse.one_size(structs, placement) else ""
		whole = f"{walk}{' NIL T' if same else ''})"
		return (f"# {placement.path}: {placement.type_name}s at {at}, as many"
		        f" as {placement.size_shown or placement.size_expr or placement.sized_by or count}"
		        " says, each measured\n"
		        f"(de {local}:count (Msg At)\n"
		        f"\t(default At 0)\n\t{many} )\n"
		        f"(de {local}:at (Msg At I)\n"
		        f"\t(default At 0)\n"
		        f"\t(and (>= I 0) (< I {many})\n"
		        f"\t\t{walk} I{same}) ) )\n"
		        f"(de {local}:span (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t(- (cdr {whole}) At {at}) )"), f"(- (cdr {whole}) At {at})", (
			f"({prefix}_each Msg (+ At {at}) {many}"
			f" {measured} '%s)")
	each  = (f"(let W {walk} (and (caddr W) {_all_of(chr(39) + '%s', 'W')}))"
	         if traverse.hands_its_index(placement) else
	         f"({prefix}_each Msg (+ At {at}) {many} {size} '%s)")
	# Held to the frame however the count is stated, as every other
	# reader's element is: a data count was held only to itself, copying
	# what Python did until 26.1563, and so read the bytes after the frame.
	frame = f"(>= (- (length Msg) O) {size}) "
	return (f"# {placement.path}: {placement.type_name}s of {size} bytes at"
	        f" {at}, as many as {placement.sized_by or count} says\n"
	        f"(de {local}:count (Msg At)\n"
	        f"\t(default At 0)\n\t{many} )\n"
	        f"(de {local}:at (Msg At I)\n"
	        f"\t(default At 0)\n"
	        f"\t(let O (+ At {at} (* I {size}))\n"
	        f"\t\t(and (>= I 0) (< I {many})\n"
	        f"\t\t\t{frame}O ) ) )"), f"(* {size} {many})", each


def _run_length(prefix: str, struct: ResolvedStruct, placement: Placement,
		read: Mapping[str, str], at: str,
		constants: dict[str, int]) -> str | None:
	"""How many elements a run of integers holds -- bytes, or wider -- as
	PicoLisp over `Msg` and `At`, or None where this slice cannot say: a
	constant, `remaining`, a member read here, or arithmetic over them.
	`remaining` is in bytes whatever the element."""
	scalar = placement.scalar
	# `u8` itself: a token set's run (`flag_word word[n]`, edges) is bytes
	# that must be one of its spellings, a check this does not ask.
	if placement.kind != "field" or scalar is None \
			or scalar.kind not in (ScalarKind.UINT, ScalarKind.SINT) \
			or scalar.is_bcd or scalar.frac_bits \
			or scalar.bits not in (8, 16, 24, 32, 40, 48, 56, 64) \
			or placement.type_name != scalar.name \
			or scalar.bits > 8 and _order(placement) not in ("big", "little") \
			or placement.element_bits != scalar.bits or placement.delimiters \
			or placement.repeat_while is not None or placement.codec \
			or placement.radix is not None or placement.located is not None \
			or placement.peek or placement.skip or placement.trimmed \
			or placement.since is not None or placement.register is not None:
		return None
	# `body[used] [size = 16]` occupies the pin whatever `used` says and is
	# held to it (edges' `pinned`); that, and an attribute that says more of
	# a run than a check does, is not read here yet.
	if placement.pinned_bits is not None \
			or {attr.name for attr in placement.attrs} - STATED:
		return None
	if placement.size_expr is not None:
		return (None if placement.length_ast is None or placement.tail_bytes
		        or placement.tail_ast is not None else
		        _size(prefix, struct, placement.length_ast, read, at,
		              constants))
	if placement.array_count is not None:
		return str(placement.array_count)
	if placement.sized_by == "remaining" and not placement.tail_bytes \
			and placement.tail_ast is None:
		return f"(max 0 (- (length Msg) At {at}))"
	# Short of members of one size behind it, `ciphertext | tag`, as Python
	# measures it (26.1657): bytes only, since Python holds a wider run's
	# whole elements and cap to the frame's end rather than to the tail.
	if placement.sized_by == "remaining" and placement.tail_ast is None \
			and scalar.bits == BITS_PER_BYTE and placement.remaining_cap is None:
		return f"(max 0 (- (length Msg) At {at} {placement.tail_bytes}))"
	if placement.sized_by is not None and placement.sized_by in read:
		return f"(min {LEAF_MAX} {read[placement.sized_by]})"
	return None


def _text_width(prefix: str, struct: ResolvedStruct, placement: Placement,
		read: dict[str, str], at: str, constants: dict[str, int]) -> str | None:
	"""How many bytes of digits a text number not ended by a delimiter
	holds, as Python's `_length_expression` says it: the width it states,
	or what a field, a sum over one or the frame says, never negative; None
	where this cannot say (26.1647)."""
	if placement.array_count is not None:
		return str(placement.array_count)
	if placement.remaining_cap is not None:
		return None
	if placement.size_expr is not None:
		if placement.length_ast is None or placement.tail_bytes \
				or placement.tail_ast is not None:
			return None
		said = _size(prefix, struct, placement.length_ast, read, at, constants)
		return None if said is None else f"(max 0 {said})"
	# Less what the members after it take, duration's `14d` (26.1077).
	if placement.sized_by == "remaining" and placement.tail_ast is None:
		tail = f" {placement.tail_bytes}" if placement.tail_bytes else ""
		return f"(max 0 (- (length Msg) At {at}{tail}))"
	if placement.sized_by is not None and placement.sized_by in read:
		return f"(max 0 (min {LEAF_MAX} {read[placement.sized_by]}))"
	return None


def _run(prefix: str, struct: ResolvedStruct, placement: Placement,
		length: str, at: str, late: bool = False) -> tuple[str, str, bool]:
	"""A run's accessors, how many bytes it declares, and whether fitting
	the frame is all its extent asks. Bytes are handed out as a list; an
	element wider than one by its index, NIL outside the count the frame
	holds, as Python's raises IndexError."""
	scalar = placement.scalar
	assert scalar is not None
	local = f"{_member(prefix, struct.name, placement.name)}"
	width = scalar.bits // BITS_PER_BYTE
	what  = placement.size_expr or placement.sized_by or placement.array_count
	if placement.size_ast is not None \
			and elements.reads_an_arm(placement.size_ast):
		what = placement.size_shown
	if width == 1:
		# All of a run the schema sizes or none, as the others hand it out:
		# two bytes of which the frame holds one are no short label. One the
		# data sizes is as much of it as is there, and so is one only some
		# versions have, as an arm's bytes are.
		bytes_ = f"(head (max 0 {length}) (nth Msg (inc (+ At {at}))))"
		if placement.array_count is not None and not late:
			bytes_ = f"(and (>= (- (length Msg) At {at}) {length}) {bytes_})"
		# How much of a capacity is content: to the first zero byte.
		content = f"(max 0 {length})"
		if "nul_terminated" in {attr.name for attr in placement.attrs}:
			content = (f"(let N (index 0 (head {length} (nth Msg (inc"
			           f" (+ At {at}))))) (if N (dec N) {length}))")
		# `:len`, a spelling no schema name can have: `name_len` beside a run
		# `name` is ZIP's, and its getter took the name a `_len` would.
		return (f"# {placement.path}: bytes at {at}, as many as {what}"
		        " says or the message holds\n"
		        f"(de {local}:len (Msg At)\n"
		        f"\t(default At 0)\n\t{content} )\n"
		        f"(de {local} (Msg At)\n"
		        f"\t(default At 0)\n"
		        f"\t{bytes_} )",
		        f"(max 0 {length})", True)
	remaining = placement.sized_by == "remaining"
	order = "le" if _order(placement) == "little" else "be"
	read  = f"({prefix}_read_{order} Msg (+ At {at} (* I {width})) {width})"
	if scalar.signed:
		read = f"({prefix}_signed {read} {width})"
	span  = length if remaining else f"(* {width} {length})"
	# A count the schema states is the count, and an element of it the frame
	# does not hold reads 0, as a field's getter does; Python's does so. One
	# only some versions have is counted by what the frame holds, there too.
	fixed = placement.array_count is not None and not late
	count = (str(placement.array_count) if fixed else
	         f"(/ (min ({local}:len Msg At)"
	         f" (max 0 (- (length Msg) At {at}))) {width})")
	if fixed:
		read = (f"(if (>= (- (length Msg) At {at} (* I {width})) {width})"
		        f" {read} 0)")
	return (f"# {placement.path}: {scalar.name}s at {at}, as many as {what}"
	        " says or the message holds\n"
	        f"(de {local}:len (Msg At)\n"
	        f"\t(default At 0)\n\t(max 0 {span}) )\n"
	        f"(de {local}:count (Msg At)\n"
	        f"\t(default At 0)\n"
	        f"\t{count} )\n"
	        f"(de {local}:value (Msg At I)\n"
	        f"\t(default At 0)\n"
	        f"\t(and (>= I 0) (< I ({local}:count Msg At))\n"
	        f"\t\t{read} ) )",
	        f"(max 0 {span})",
	        # `[remaining]` is the frame's to size, and what `validate` asks
	        # of it is whole elements and its cap in bytes, both stated by
	        # the caller (26.736, 26.1469); a cap with no width in bytes is not.
	        placement.remaining_cap is None
	        or cap_bytes({}, placement) is not None)


def _past(at: str | None, bit: int, size: int) -> tuple[str | None, int]:
	"""The byte `size` bits past bit `bit` of the one at `at`, and the bit
	in it."""
	whole, left = divmod(bit + size, BITS_PER_BYTE)
	if at is None:
		return None, left
	if at.isdigit():
		return str(int(at) + whole), left
	return (f"(+ {at} {whole})" if whole else at), left


def _reserved(prefix: str, placement: Placement, at: str,
		bit: int) -> str | None:
	"""What `validate` asks of reserved bits: empty where nothing, None
	where it is something this does not check."""
	size = placement.size_bits
	if placement.pinned_runs is not None:
		if bit or size % BITS_PER_BYTE:
			return None
		pins = " ".join("(" + " ".join(map(str, one)) + ")"
		                for one in placement.pinned_runs)
		return (f"(member (head {size // BITS_PER_BYTE}"
		        f" (nth Msg (inc (+ At {at})))) '({pins}))")
	policy = reserved_constraint(placement.attrs)
	if policy is None:
		return ""
	if placement.bit_order is None and (bit or size % BITS_PER_BYTE):
		return None
	msb  = "NIL" if placement.bit_order is ast.BitOrder.LSB_FIRST else "T"
	want = 0 if policy == "must_be_zero" else (1 << size) - 1
	return f"(= {want} ({prefix}_bits Msg (+ At {at}) {bit} {size} {msb}))"


def _constraints(struct: ResolvedStruct, placement: Placement,
		env: object, read: Mapping[str, str] | None = None
		) -> list[tuple[str, int | str]] | None:
	"""`(kind, value)` for each constraint on this member, or None where one
	is a kind or a value this slice does not check. A bound may be a member
	of the struct, as `read` reads it."""
	found: list[tuple[str, int | str]] = []
	for attr in placement.attrs:
		if attr.name not in CHECKED:
			if attr.name in ("must_be_zero", "must_be_one", "matches",
			                 "chars", "encoding"):
				return None
			continue
		if attr.value is None:
			return None
		value: int | str
		try:
			value = evaluate(attr.value, env)  # type: ignore[arg-type]
		except SituError:
			named = expr_to_source(attr.value)
			if read is None or named not in read \
					or not isinstance(attr.value, ast.NameRef):
				return None
			value = read[named]
		found.append((attr.name, value))
	return found


def _closed_enums(schema: ast.Schema, env: object) -> dict[str, list[int]]:
	"""Each integer enum's member values where it is closed, an empty list
	where `default = pass` leaves it open; absent where a value is not a
	number, so a field of it gets no validate here."""
	found: dict[str, list[int]] = {}
	for decl in schema.decls:
		if not isinstance(decl, ast.EnumDecl):
			continue
		# A byte-run enum's members as their words (26.1468).
		runs = getattr(env, "byte_enums", {}).get(decl.name)
		if decl.width is not None and runs is not None \
				and all(len(run) <= 8 for run in runs.values()):
			found[decl.name] = ([] if decl.default is ast.EnumDefault.PASS
			                    else [int.from_bytes(run, "big")
			                          for run in runs.values()])
			continue
		if decl.width is not None:
			continue
		values: list[int] = []
		for member in decl.members:
			try:
				value = evaluate(member.value, env)  # type: ignore[arg-type]
			except SituError:
				break
			values.append(value)
		else:
			found[decl.name] = ([] if decl.default is ast.EnumDefault.PASS
			                    else values)
	return found


def _enum_constants(schema: ast.Schema, env: object) -> dict[str, int]:
	"""Each integer enum's members as a rule spells them, `kind.low`, and a
	byte-run enum's as their words (26.1468)."""
	found: dict[str, int] = {}
	for name, runs in getattr(env, "byte_enums", {}).items():
		for member, run in runs.items():
			if len(run) <= 8:
				found[f"{name}.{member}"] = int.from_bytes(run, "big")
	for decl in schema.decls:
		if not isinstance(decl, ast.EnumDecl) or decl.width is not None:
			continue
		for member in decl.members:
			try:
				found[f"{decl.name}.{member.name}"] = evaluate(
					member.value, env)  # type: ignore[arg-type]
			except SituError:
				continue
	return found


def _enums(prefix: str, schema: ast.Schema, env: object) -> list[str]:
	"""An integer enum's members as constants: what an arm's case is
	compared with, and what a caller names a message ID by."""
	lines: list[str] = []
	for decl in schema.decls:
		if not isinstance(decl, ast.EnumDecl):
			continue
		for member in decl.members:
			try:
				value = evaluate(member.value, env)  # type: ignore[arg-type]
			except SituError:
				value = None
			run = getattr(env, "byte_enums", {}).get(decl.name, {}) \
				.get(member.name)
			if not isinstance(value, int) and run is not None \
					and len(run) <= 8:
				# Its word, which a `:word` getter answers (26.1468).
				lines.append(f"(de {prefix}_{decl.name}_{member.name} ()"
				             f" {int.from_bytes(run, 'big')})")
				continue
			if not isinstance(value, int):
				lines.append(f"# No constant for {decl.name}.{member.name}:"
				             " its value is not a number.")
				continue
			lines.append(f"(de {prefix}_{decl.name}_{member.name} () {value})")
	return lines


def _handed(prefix: str, struct: ResolvedStruct, placement: Placement,
		inner: ResolvedStruct,
		read: Mapping[str, str], constants: Mapping[str, int]) -> str | None:
	"""What a member hands `inner`'s parameters, in the order `inner` names
	them and each after a space, or None where one is more than a member, a
	number or a constant."""
	by_name = dict(placement.arguments_ast)
	given = ""
	# The element's own index, and an element of a run read before
	# (26.1897), by what `_truth` asks for each.
	read = {**read, ast.EACH: "Nth"} \
		if traverse.hands_its_index(placement) else dict(read)
	for wanted in arguments(inner):
		value = by_name.get(wanted.name)
		if isinstance(value, ast.IntLiteral):
			given += f" {value.value}"
			continue
		# `offset(s)` of this struct, which a holder hands down as its start
		# (26.1601): where it begins in the message, `At`.
		if isinstance(value, ast.Call) and value.name == "offset" \
				and len(value.args) == 1 \
				and isinstance(value.args[0], ast.NameRef) \
				and value.args[0].name == struct.name:
			given += " At"
			continue
		name = expr_to_source(value) \
			if isinstance(value, (ast.NameRef, ast.Access)) else ""
		if name in read:
			given += f" {read[name]}"
		elif name in constants:
			given += f" {constants[name]}"
		else:
			# Arithmetic over nothing that can be below zero, held to what the
			# parameter takes as every backend holds it.
			signed = any(held.scalar is not None and held.scalar.signed
			             for held in struct.layout.placements)
			for call in elements.outermost(value) if value is not None else ():
				one    = elements.of_text(expr_to_source(call, explicit=True),
				                          struct.name, _structs)
				text   = _element(prefix, struct, call, read, dict(constants))
				signed = signed or one.signed or text is None
				read[expr_to_source(call)] = text or ""
			said = None if value is None or signed else _truth(
				value, read, constants, True, True)
			bounds = handed_range(struct, wanted,
			                      dict(placement.arguments)[wanted.name])
			if said is not None and bounds is not None:
				said = f"(max {bounds[0]} (min {bounds[1]} {said}))"
			if said is None:
				return None
			given += f" {said}"
	return given


def _taking(block: str, prefix: str, struct: str, taken: list[str]) -> str:
	"""A struct's functions, each taking its parameters after what it takes
	already and handing them to the others of the struct it calls.

	What asks about the frame alone takes none, and nor does a run's
	`:more`: the walk calls it with an element, and it finds the struct's
	parameters bound by the function that walks."""
	extra = "".join(f" {one}" for one in taken)
	own   = re.compile(rf"\(de ({re.escape(prefix)}_{re.escape(struct)}"
	                   r"[:_][\w:]+) \((Msg At(?: \w+)*)\)")
	names = {name for name, _ in own.findall(block)
	         if not name.endswith((":more", f"_{struct}_fits"))}
	block = own.sub(lambda m: f"(de {m[1]} ({m[2]}{extra if m[1] in names else ''})",
	                block)
	# Inside a sized variant's window the bytes are `Fr`, the frame cut
	# to it: a call there without the arguments bound them to NIL, and
	# every arm a parameter chooses read as absent (26.1575).
	return re.sub(rf"\(({re.escape(prefix)}_{re.escape(struct)}[:_][\w:]+) (Msg|Fr) At\)",
	              lambda m: f"({m[1]} {m[2]} At{extra if m[1] in names else ''})",
	              block)


def _switched(prefix: str, struct: ResolvedStruct, source: str,
		read: Mapping[str, str], at: str, constants: dict[str, int],
		) -> str | None:
	"""What a variant switches on where it is arithmetic over fields
	(26.1882), as a number; None where it reads what this does not."""
	expr = parsed(source)
	if not is_truth(expr):
		return _size(prefix, struct, expr, read, at, constants, place=True)
	held = _truth(expr, read, constants)
	return None if held is None else f"(if {held} 1 0)"


def _arms(prefix: str, struct: ResolvedStruct, variant: Placement,
		structs: dict[str, ResolvedStruct],
		extents: set[str] = frozenset()) -> list[str]:  # type: ignore[assignment]
	"""Which arm a variant selects, and where each struct arm's struct
	sits: an offset where it is the one selected, NIL where it is not --
	as the generated Python's arm raises."""
	by_path = {held.path: held for held in struct.layout.placements}
	chooser = by_path.get(f"{struct.name}.{variant.discriminant}")
	ask: str | None = None
	if chooser is not None:
		if _readable(struct, chooser) is None:
			ask = f"({_member(prefix, struct.name, chooser.name)} Msg At)"
	elif variant.discriminant and variant.discriminant != "remaining":
		# Arithmetic over fields, each by its getter (26.1882).
		ask = _switched(prefix, struct, variant.discriminant, {
			held.name: f"({_member(prefix, struct.name, held.name)} Msg At)"
			for held in struct.layout.placements
			if held.path == f"{struct.name}.{held.name}"
			and held.scalar is not None and _readable(struct, held) is None},
			"0", {})
	if ask is None:
		return [f"# No arms for {variant.path}: its discriminant is not a"
		        " member this slice reads."]
	if variant.sized_by is not None or variant.size_expr is not None \
			or variant.size_ast is not None:
		# One `_variant` did not write, for an arm of it. Every backend's arm is then the variant's window, refused where
		# it is shorter than the arm's struct; this measures no window.
		return [f"# No arms for {variant.path}: a sized variant's arm is"
		        " its window, which this slice does not measure."]
	named = [arm.value for arm in variant.arm_cases if arm.value is not None]
	lines = [f"# {variant.path}: which arm `{variant.chosen_by}` selects."]
	for arm, member in arm_members(struct, variant):
		if member is None or member.type_name not in structs:
			continue
		local = c_name(local_name(struct, member))
		# One struct, not a run of them in any spelling: edges'
		# `unwalkable_arm` holds `piece recs[n]`, counted by the data.
		if member.offset_bits is None or member.offset_bits % BITS_PER_BYTE \
				or member.array_count is not None or member.arguments \
				or member.sized_by is not None or member.size_expr is not None \
				or member.repeat_while is not None or member.delimiters:
			lines.append(f"# No arm {local}: it is not one struct at a"
			             " static offset.")
			continue
		inner = structs[member.type_name or ""].layout
		measured = member.type_name in extents
		if (not inner.is_fixed_size or inner.size_bytes is None) \
				and not measured:
			# Every backend refuses an arm whose struct overruns the frame,
			# which means measuring it, and this one this slice cannot.
			lines.append(f"# No arm {local}: its struct has no one size"
			             " this slice can measure.")
			continue
		at = member.offset_bits // BITS_PER_BYTE
		if arm.value is None:
			chosen = (f"(not (member {ask} '({' '.join(map(str, named))})))"
			          if named else "T")
		else:
			chosen = f"(= {ask} {arm.value})"
		# Held to its struct's minimum, as every backend's arm view is
		# (26.1466): an arm the frame cannot hold is not handed out.
		if measured:
			# Its declared extent and its floor (26.1466), held to the
			# frame, as the backends hold the arm's view.
			least = size_floor(structs, member.type_name)
			takes = f"({prefix}_{member.type_name}:extent Msg (+ At {at}))"
			fits  = (f"(>= (- (length Msg) At {at}) {takes})"
			         f" (>= {takes} {least})")
		else:
			fits = f"(>= (- (length Msg) At {at}) {inner.size_bytes})"
		lines.append(f"(de {_member(prefix, struct.name, local)} (Msg At)\n"
		             f"\t(default At 0)\n"
		             f"\t(and {chosen}\n"
		             f"\t\t{fits}\n"
		             f"\t\t(+ At {at}) ) )")
	return lines


def _looked_up(expr: ast.Call, at: str) -> str:
	"""One number of a table, whose first is 1 to `get`, and 0 where there is
	none (26.2038). `get` takes a small number alone."""
	values = looked_up(expr)
	return (f"(let N {at} (if (and (ge0 N) (> {len(values)} N)) (get '("
	        + " ".join(map(str, values)) + ") (inc N)) 0))")


def _truth(expr: ast.Expr, reads: Mapping[str, str],
		constants: Mapping[str, int], divides: bool = False,
		amount: bool = False, taken: bool = False) -> str | None:
	"""A condition as PicoLisp, true or NIL -- or where `amount`, the number
	it is -- or None where it reads what this does not. A number is true where it is not zero. `divides` where
	nothing read can be negative: PicoLisp's `/` and `%` round to zero."""
	if amount:
		return _truth(ast.Binary(expr.span, "!=", expr, ast.IntLiteral(
			expr.span, 0, "0")), reads, constants, divides, taken=True)

	def least(node: ast.Expr) -> int | None:
		"""What a sum cannot be below, or None: GPT's `(entry_count * 128 +
		sector - 1) / sector` takes one from what is no less than a
		sector."""
		if isinstance(node, ast.IntLiteral):
			return node.value
		if isinstance(node, (ast.NameRef, ast.Access)):
			return constants.get(expr_to_source(node), 0)
		if isinstance(node, ast.Binary) and node.op in ("+", "-"):
			left = least(node.left)
			by   = node.right
			more = least(by) if node.op == "+" or isinstance(
				by, ast.IntLiteral) or expr_to_source(by) in constants else None
			if left is None or more is None:
				return None
			return left + more if node.op == "+" else left - more
		return 0 if unsigned(node) else None

	def unsigned(node: ast.Expr) -> bool:
		"""Whether it cannot be below zero: built of what is read, where
		nothing read is signed, and of numbers that are not, by what keeps
		them so."""
		if isinstance(node, ast.Binary) and node.op == "-":
			held = least(node)
			return held is not None and held >= 0
		if isinstance(node, ast.IntLiteral):
			return node.value >= 0
		if isinstance(node, ast.Call) and node.name in ("min", "max"):
			return all(unsigned(one) for one in node.args)
		if isinstance(node, ast.Call) and node.name == ast.LOOKUP:
			return True
		if isinstance(node, (ast.CharLiteral, ast.Remaining, ast.Call)):
			return isinstance(node, ast.CharLiteral) or isinstance(
				node, ast.Remaining) or node.name in (
					"size", ast.EACH, ast.ELEMENT)
		if isinstance(node, (ast.NameRef, ast.Access)):
			name = expr_to_source(node)
			return constants.get(name, 0) >= 0
		if isinstance(node, ast.Binary) \
				and node.op in ("+", "*", "/", "%", "&", "|", "^", ">>", "<<"):
			return unsigned(node.left) and unsigned(node.right)
		return False

	def number(node: ast.Expr) -> str | None:
		if isinstance(node, ast.IntLiteral):
			return str(node.value)
		if isinstance(node, ast.CharLiteral):
			return str(node.code)
		if isinstance(node, ast.Remaining):
			return reads.get("remaining")
		if isinstance(node, ast.Unary) and node.op == "-":
			held = number(node.operand)
			return None if held is None else f"(- {held})"
		if isinstance(node, (ast.NameRef, ast.Access)):
			name = expr_to_source(node)
			return reads.get(name) or (
				str(constants[name]) if name in constants else None)
		if isinstance(node, ast.Binary) and node.op in ("+", "-", "*", "&", "|"):
			left, right = number(node.left), number(node.right)
			return None if left is None or right is None else \
				f"({node.op} {left} {right})"
		# `x|` keeps the sign apart, so of what has none (26.2020).
		if isinstance(node, ast.Binary) and node.op == "^" and divides \
				and unsigned(node):
			left, right = number(node.left), number(node.right)
			return None if left is None or right is None else \
				f"(x| {left} {right})"
		if isinstance(node, ast.Binary) and node.op in ("<<", ">>") \
				and divides and isinstance(node.right, ast.IntLiteral):
			left = number(node.left)
			by   = node.right.value
			return None if left is None else \
				f"(>> {by if node.op == '>>' else -by} {left})"
		# By a field: 0 where the amount is 64 or more, or below zero, as
		# every reader answers (26.1630, 26.1634). ext4's
		# `8 << (10 + log_block_size)`, and its superblock had no validate.
		if isinstance(node, ast.Binary) and node.op in ("<<", ">>") \
				and divides and unsigned(node.left):
			left, amount = number(node.left), number(node.right)
			if left is None or amount is None:
				return None
			shift = amount if node.op == ">>" else f"(- {amount})"
			return (f"(if (and (>= {amount} 0) (> 64 {amount}))"
			        f" (>> {shift} {left}) 0)")
		# Of what cannot be below zero, by what cannot be either, where
		# PicoLisp's rounding to zero is everyone's: by a constant, or by
		# what is 0 where it is zero, as every reader answers (26.1633).
		# SSH's `(packet_length + 4) % 8`, GPT's `/ sector`.
		if isinstance(node, ast.Binary) and node.op in ("/", "%") and divides \
				and unsigned(node.left) and unsigned(node.right):
			left, right = number(node.left), number(node.right)
			if left is None or right is None:
				return None
			if isinstance(node.right, ast.IntLiteral):
				return (f"({node.op} {left} {right})"
				        if node.right.value > 0 else "0")
			return f"(if (=0 {right}) 0 ({node.op} {left} {right}))"
		# A truth is 1 or 0 where a number is wanted (26.1552).
		if isinstance(node, ast.Binary) and node.op in (*COMPARED, "&&", "||") \
				or isinstance(node, ast.Unary) and node.op == "!":
			held = _truth(node, reads, constants, divides)
			return None if held is None else f"(if {held} 1 0)"
		# `min` and `max`, PicoLisp's own: pcapng hands its packet
		# `body_length = max(total_length, 12) - 12` (26.1640).
		if isinstance(node, ast.Call) and node.name in ("min", "max") \
				and len(node.args) == 2:
			one, two = number(node.args[0]), number(node.args[1])
			return None if one is None or two is None else \
				f"({node.name} {one} {two})"
		if isinstance(node, ast.Call) and node.name == ast.LOOKUP:
			index = number(node.args[0])
			return None if index is None else _looked_up(node, index)
		# `size(s)` and `size(s.m)`, worked out where they stand.
		if isinstance(node, ast.Call):
			return reads.get(expr_to_source(node))
		return None

	if isinstance(expr, ast.Binary) and expr.op in ("&&", "||"):
		left  = _truth(expr.left, reads, constants, divides)
		right = _truth(expr.right, reads, constants, divides)
		return None if left is None or right is None else \
			f"({'and' if expr.op == '&&' else 'or'} {left} {right})"
	if isinstance(expr, ast.Binary) and expr.op in COMPARED:
		one, two = number(expr.left), number(expr.right)
		if taken:
			return one
		return None if one is None or two is None else \
			f"({COMPARED[expr.op]} {one} {two})"
	if isinstance(expr, ast.Unary) and expr.op == "!":
		held = _truth(expr.operand, reads, constants, divides)
		return None if held is None else f"(not {held})"
	value = number(expr)
	return None if value is None else f"(n0 {value})"


#: How an `[encoding]` is asked, by its name.
ENCODINGS = {"utf8": "utf8", "ascii": "ascii"}
#: And UTF-16's, of a run of `u16`s: whether its code units are big-endian.
UTF16 = {"utf16le": "NIL", "utf16be": "T"}


def _words(prefix: str, grammars: "Mapping[str, grammar.Dfa]",
		text: str) -> list[str]:
	"""The grammars `text` asks a run of, each with its table."""
	found = []
	for name in sorted(grammars):
		call = f"{prefix}_word:{c_name(name)}"
		if f"({call} " not in text:
			continue
		dfa   = grammar.flat(grammars[name])
		rows  = [dfa.table[at:at + dfa.class_count] for at in
		         range(0, len(dfa.table), dfa.class_count)]
		final = [state for state in range(dfa.states)
		         if (dfa.accepting[state >> 3] >> (state & 7)) & 1]
		found.append(
			f"# The grammar {name}.\n(de {call} (L)\n\t({prefix}_word L\n\t\t'("
			+ " ".join(map(str, dfa.classes)) + ")\n\t\t'("
			+ "\n\t\t\t".join("(" + " ".join(map(str, row)) + ")"
			                for row in rows)
			+ ")\n\t\t'(" + " ".join(map(str, final)) + ") ) )")
	return found


def _spelled(prefix: str, decl: ast.TokensDecl,
		arms: Mapping[str, bytes]) -> str:
	"""What `validate` asks of a run a token set types, `%s` standing for
	its bytes: one of the set's spellings, as Python's `which` finds it --
	the whole run, folded to ASCII lower case where the set ignores case --
	and nothing where an unknown spelling is `pass` (0055)."""
	if decl.effective_default is not ast.EnumDefault.ERROR:
		return ""
	held = "%s"
	if decl.case_insensitive:
		held = "(mapcar '((B) (if (<= 65 B 90) (+ B 32) B)) %s)"
	words = " ".join("(" + " ".join(map(str, run.lower() if decl.case_insensitive
	                                    else run)) + ")"
	                 for run in arms.values())
	return f"\t\t(member {held} '({words}))"


def _run_checks(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, size: str, structs: dict[str, ResolvedStruct],
		validated: set[str], value: str | None = None) -> list[str] | None:
	"""What `validate` asks for a byte run's attributes, or None where one
	is not asked here. The run is `size` bytes at `at`; VALUE, where its
	getter hands out less -- `[trim]` -- is what a class and a grammar are
	asked of, as Python asks them of the property and an encoding of the
	raw bytes (26.1662)."""
	held_ = f"(head {size} (nth Msg (inc (+ At {at}))))"
	said  = value or held_
	stated = {attr.name for attr in placement.attrs}
	found: list[str] = []
	if "nul_terminated" in stated:
		# Of all its bytes, as Python asks an encoding of them too.
		found.append(f"\t\t(member 0 {held_})")
	if "must_eq" in stated:
		pins = pinned_runs(placement)
		if pins is None or stated != {"must_eq"}:
			return None
		found.append(f"\t\t(member {held_} '("
		             + " ".join("(" + " ".join(map(str, one)) + ")"
		                        for one in pins) + "))")
	if "chars" in stated:
		held = chars.of(placement.attrs)
		if held is None:
			return None
		# The class as its runs of neighbours: `a-z` is one test, not 26.
		spans: list[list[int]] = []
		for byte in sorted(held):
			if spans and spans[-1][1] == byte - 1:
				spans[-1][1] = byte
			else:
				spans.append([byte, byte])
		tests = " ".join(f"(= B {low})" if low == high else f"(<= {low} B {high})"
		                 for low, high in spans)
		found.append(f"\t\t(fully '((B) (or {tests})) {said})")
	if "holds" in stated:
		name  = holds_of(placement)
		inner = structs.get(name or "")
		if inner is None or inner.name not in validated or arguments(inner):
			return None
		# Its frame is the run, so the message it is asked of ends there.
		found.append("\t\t" + _cut(prefix, "M", f"(+ At {at} {size})",
		             f"\n\t\t\t({prefix}_{inner.name}_validate M (+ At {at}))"))
	for attr in placement.attrs:
		named = getattr(attr.value, "name", "")
		if attr.name == "encoding" and named in UTF16 \
				and placement.element_bits == 16:
			# Over the run's bytes, as Python's `utf16le_valid` asks them,
			# whatever order the run's own numbers are read in (0044).
			found.append(f"\t\t({prefix}_utf16 {held_} {UTF16[named]})")
		elif attr.name == "encoding":
			if named not in ENCODINGS:
				return None
			found.append(f"\t\t({prefix}_{ENCODINGS[named]} {held_})")
		elif attr.name == "matches":
			found.append(f"\t\t({prefix}_word:{c_name(named)} {said})")
	# `[trim]` says what the value is, not what its bytes may be.
	# And `[escape]` how its scan reads, which `_scanned` does.
	# `[secret]` that it is erased when done with, which `validate` does not
	# ask in any language (14.6); `[case_insensitive]` how it compares.
	return found if stated <= {"must_eq", "chars", "holds", "encoding",
	                           "matches", "trim", "escape", "secret",
	                           "case_insensitive", "nul_terminated"} else None


def _measure(prefix: str, struct: ResolvedStruct, placement: Placement,
		inner: ResolvedStruct, read: Mapping[str, str],
		constants: Mapping[str, int]) -> str | None:
	"""What a walk calls to measure one element of a run of `inner`: its
	`:extent`, or where the run hands the element arguments, a function
	handing them, as a fixed element's check is handed them (26.1638). pcap's
	records take the file's byte order, and the run of them was unread."""
	if not placement.arguments:
		return f"'{prefix}_{inner.name}:extent"
	handed = _handed(prefix, struct, placement, inner, read, constants)
	if handed is None:
		return None
	return f"'((M O) ({prefix}_{inner.name}:extent M O{handed}))"


def _while_run(prefix: str, struct: ResolvedStruct, placement: Placement,
		at: str, names: Names, structs: dict[str, ResolvedStruct], extents: set[str],
		reads: Mapping[str, Mapping[str, str]],
		constants: dict[str, int],
		places: dict[str, str],
		read: Mapping[str, str]) -> tuple[str, str, str] | None:
	"""A run of structs that ends after the element its condition denies, or
	at a delimiter where one would start, or with the frame: the same
	accessors as a counted one and `name:ended`, how many bytes it takes, and what `validate` asks,
	`%s` standing for an element's."""
	inner = structs.get(placement.type_name or "")
	# `while (c) | end` only where a condition asks it (26.1673).
	if inner is None or placement.repeat_or_end \
			and placement.repeat_ast is None \
			or {attr.name for attr in placement.attrs} - {"non_canonical"} \
			or placement.remaining_cap is not None \
			and (placement.sized_by != "remaining"
			     or cap_bytes(structs, placement) is None
			     and cap_count(structs, placement) is None) \
			or placement.tail_bytes \
			or placement.tail_ast is not None \
			or placement.delimiter_or_end and not placement.delimiters \
			or not placement.delimiter_consumed \
			and not (placement.delimiters and not element_lead(structs, placement)
			         and placement.repeat_ast is None) \
			or placement.codec is not None or placement.located is not None \
			or placement.since is not None or placement.skip \
			or not (inner.layout.is_fixed_size and inner.layout.size_bytes
			        or inner.name in extents):
		return None
	local = f"{_member(prefix, struct.name, placement.name)}"
	measured = _measure(prefix, struct, placement, inner, read, constants)
	if measured is None:
		return None
	size  = (str(inner.layout.size_bytes) if inner.layout.is_fixed_size
	         else measured)
	if placement.delimiters:
		if placement.repeat_ast is not None or placement.delimiter_cap \
				or placement.delimiter_quote is not None \
				or placement.delimiter_escape is not None:
			return None
		# The longest first, as every reader takes it.
		delims = " ".join("(" + " ".join(map(str, one)) + ")" for one in
		                  sorted(placement.delimiters, key=len, reverse=True))
		# Behind the whitespace an element would skip, where its first
		# member skips some (26.995): `(a )` is one item.
		lead = element_lead(structs, placement)
		# Room for the one terminator where an element would start, where
		# Python's walk asks for it (`_record_guard`, `record_simple`), and
		# a byte otherwise: a frame ending in `\r` of `\r\n` is no element
		# more (26.1647, 26.1655).
		room = (len(placement.delimiters[0])
		        if record_simple(tuple(placement.delimiters),
		                         record_open(placement)) else 1)
		skips = f" '({' '.join(map(str, lead))}))" if lead else ")"
		walk = (f"({prefix}_until Msg (+ At {at}) {size} '({delims}) {room}"
		        + skips)
		if traverse.hands_its_index(placement):
			if not placement.delimiter_consumed:
				return None
			walk = (f"({prefix}_indexed Msg (+ At {at}) NIL {size} NIL NIL NIL"
			        f" '({delims}) {room}{skips}")
		# `before`: the delimiter is the next member's, so the run stops
		# short of it, and looks for it wherever a byte is left, as
		# Python's walk does (26.1694).
		if not placement.delimiter_consumed:
			walk = f"({prefix}_before Msg (+ At {at}) {size} '({delims}))"
		head = (f"# {placement.path}: {inner.name}s at {at}, to one of"
		        f" {list(placement.delimiters)}\n")
	elif placement.sized_by == "remaining":
		walk = (f"({prefix}_indexed Msg (+ At {at}) NIL {size})"
		        if traverse.hands_its_index(placement) else
		        f"({prefix}_rest Msg (+ At {at}) {size})")
		head = (f"# {placement.path}: {inner.name}s at {at}, to the frame's"
		        " end\n")
	elif placement.repeat_ast is not None:
		more = _truth(placement.repeat_ast, {
			**reads.get(inner.name, {}),
			"remaining": "(- (length Msg) Next)"}, constants)
		if more is None:
			return None
		walk = (f"({prefix}_indexed Msg (+ At {at}) NIL {size} NIL"
		        if traverse.hands_its_index(placement) else
		        f"({prefix}_while Msg (+ At {at}) {size}") \
			+ f" '{local}:more {placement.repeat_cap or 'NIL'})"
		head = (f"# {placement.path}: {inner.name}s at {at}, to the first for"
		        f" which {placement.repeat_shown or placement.repeat_while}"
		        " does not hold\n"
		        f"(de {local}:more (Msg At Next)\n\t{more} )\n")
	else:
		return None
	walk = names.name("V", walk, f"the walk of {placement.name}")
	places[placement.name] = f"(car {walk})"
	# A run of fixed elements to the frame's end spans what is left, a part
	# of an element and all, as the other readers measure it: TLS's
	# `size(all)` against its length, and what follows a struct that ends
	# in one (26.1631). Elements each saying their size are walked.
	spans = (f"(max 0 (- (length Msg) At {at}))"
	         if placement.sized_by == "remaining" and inner.layout.is_fixed_size
	         else f"(- (cadr {walk}) At {at})")
	# `| end`: a walk that reached the frame's end ended the run, as Python's
	# `_ended` has it; of `until "\0" | end`, ID3's frames, Python's
	# `validate` asks no end at all (`must_be_terminated`). And the frame
	# holds the struct's least, which no element need make up: Python's
	# `SIZE_MIN` (26.1673).
	ended = (f"(or (caddr {walk}) (>= (cadr {walk}) (length Msg)))"
	         if placement.repeat_or_end else f"(caddr {walk})")
	# Nor of one `before` its delimiter, which is the next member's
	# (`must_be_terminated`).
	asked = ("T" if placement.delimiter_or_end
	         or placement.delimiters and not placement.delimiter_consumed
	         else ended)
	least = (f" (>= (- (length Msg) At) {struct.layout.size_bits // BITS_PER_BYTE})"
	         if placement.repeat_or_end or placement.delimiter_or_end else "")
	return (f"{head}"
	        f"(de {local}:count (Msg At)\n\t(default At 0)\n"
	        f"\t(length (car {walk})) )\n"
	        f"(de {local}:at (Msg At I)\n\t(default At 0)\n"
	        f"\t(and (>= I 0) (get (car {walk}) (inc I))) )\n"
	        f"(de {local}:span (Msg At)\n\t(default At 0)\n"
	        f"\t(- (cadr {walk}) At {at}) )\n"
	        f"(de {local}:ended (Msg At)\n\t(default At 0)\n"
	        f"\t{ended} )"), spans, (
		f"(and{least} {asked}"
		# `[remaining] max 256` holds the rest to its cap, in bytes, as
		# Python's `validate` holds it: PNG's palette (26.1469, 26.1664).
		# Elements of no one size are counted (26.1802).
		+ (f" (<= (length (car {walk})) {placement.remaining_cap})"
		   if cap_count(structs, placement) is not None else
		   f" (<= (max 0 (- (length Msg) At {at}))"
		   f" {cap_bytes(structs, placement)})"
		   if placement.remaining_cap is not None else "")
		+ (f" {_all_of(chr(39) + '%s', walk)})"
		   if traverse.hands_its_index(placement) else
		   f" (fully '((O) ('%s Msg O)) (car {walk})))"))


def _arm_elsewhere(prefix: str, struct: ResolvedStruct, member: Placement,
		inner: ResolvedStruct, read: Mapping[str, str],
		validated: set[str], extents: set[str],
		constants: dict[str, int]) -> tuple[str, str | None] | None:
	"""An arm that is one struct the message holds elsewhere, `at` a place:
	none of the variant's bytes, and where it is the arm, in the message
	and valid there, as Python's view of the arm is asked -- TIFF's value
	beyond its entry, a section list's next. Its bytes and its place are
	read by nothing here. None where it is more: a struct nothing here
	measures, a place this cannot work out."""
	if member.located_ast is None or member.kind != "field" or member.attrs \
			or member.codec is not None or member.since is not None \
			or member.delimiters or member.repeat_while is not None \
			or member.skip or member.peek or member.array_count is not None \
			or member.sized_by is not None or member.size_expr is not None \
			or not (inner.layout.is_fixed_size or inner.name in extents) \
			or inner.layout.size_bytes is None:
		return None
	# A place read from behind what the data sizes is no place where the
	# frame ends first, as `_placed` says.
	if any(named.scalar is not None and named.offset_bits is None
	       and not named.parameter
	       for named in fields_named(struct, member.located or "")):
		return None
	place = _size(prefix, struct, member.located_ast, read, "0", constants,
	              place=True)
	given = _handed(prefix, struct, member, inner, read, constants)
	if place is None or given is None:
		return None
	if member.located_from_self:
		place = f"(+ At {place})"
	# The message's, not the frame's: Python holds the place to its buffer.
	if not inner.layout.is_fixed_size:
		# As much of it as it says it is, and no less than it can be, as
		# `_placed` asks a member there.
		return "0", None if inner.name not in validated else (
			f"(let O {place} (and (<= 0 O (length Msg))"
			f" (let N ({prefix}_{inner.name}:extent Msg O{given})"
			f" (and (>= (- (length Msg) O) N) (>= N {inner.layout.size_bytes})))"
			f" ({prefix}_{inner.name}_validate Msg O{given})))")
	return "0", None if inner.name not in validated else (
		f"(let O {place} (and (ge0 O)"
		f" (>= (- (length Msg) O) {inner.layout.size_bytes})"
		f" ({prefix}_{inner.name}_validate Msg O{given})))")


def _arm_run(prefix: str, struct: ResolvedStruct, member: Placement,
		inner: ResolvedStruct, at: str, read: Mapping[str, str],
		structs: dict[str, ResolvedStruct],
		extents: set[str], validated: set[str],
		constants: dict[str, int], window: str) -> tuple[str, str | None] | None:
	"""An arm that is a run of structs, to the end of the frame or of the
	variant's `window`, or as many as a count says: how many bytes it
	takes, and what `validate` asks of it -- every element in the frame
	and each through its own validator, as Python's `validate` walks it --
	or None where it is another shape. DTLS's handshake fragments, PNG's
	suggested palette. The arm is read by nothing here: no accessor."""
	# Python's walk stops at an element of no bytes where these refuse
	# or go on: none can be one.
	if member.kind != "field" or member.scalar is not None or member.attrs \
			or not size_floor(structs, inner.name) \
			and not traverse.passes_empty(structs, member) \
			or member.delimiters or member.repeat_while is not None \
			or member.repeat_or_end or member.codec is not None \
			or member.located is not None or member.since is not None \
			or member.pinned_bits is not None \
			or member.tail_bytes \
			or member.tail_ast is not None \
			or not (inner.layout.is_fixed_size and inner.layout.size_bytes
			        or inner.name in extents):
		return None
	measured = _measure(prefix, struct, member, inner, read, constants)
	handed   = _handed(prefix, struct, member, inner, read, constants)
	if measured is None or handed is None:
		return None
	fixed = inner.layout.is_fixed_size
	size  = str(inner.layout.size_bytes) if fixed else measured
	check = None if inner.name not in validated else (
		f"'((M O) ({prefix}_{inner.name}_validate M O{handed}))" if handed
		else f"'{prefix}_{inner.name}_validate")
	start = f"(+ At {at})"
	each  = traverse.hands_its_index(member)
	every = "'((M O) T)" if check is None else check
	if member.sized_by == "remaining" and member.array_count is None:
		# Elements that measure themselves end where the last does, which
		# only a window states; the frame's end is that of fixed ones.
		if not window and not fixed:
			return None
		walk = f"({prefix}_indexed Msg {start} NIL {size})" if each \
			else f"({prefix}_rest Msg {start} {size})"
		most = "" if member.remaining_cap is None else \
			f" (<= (length (car W)) {member.remaining_cap})"
		return (window or f"(max 0 (- (length Msg) At {at}))",
		        None if check is None else
		        f"(let W {walk} (and (caddr W){most} "
		        + (_all_of(check, "W") if each else
		           f"(fully '((O) ({check} Msg O)) (car W))") + "))")
	if member.array_count is not None:
		count = str(member.array_count)
	elif member.sized_by is not None and member.sized_by in read:
		count = f"(min {LEAF_MAX} {read[member.sized_by]})"
	else:
		return None
	many = f"(max 0 {count})"
	if each:
		passes = " T" if traverse.passes_empty(structs, member) else ""
		held   = (f"(let W ({prefix}_indexed Msg {start} {many} {size}{passes})"
		          f" (and (caddr W) {_all_of(every, 'W')}))")
		return (window, held) if window else (
			f"(* {size} {many})", None if check is None else held) if fixed \
			else None
	if window:
		# The arm is the window, and every element the count names has to
		# be whole in it, as Python walks a sized arm's run (26.1683).
		return (window,
		        f"({prefix}_upto Msg {start} {many} {size} {every})")
	# A count of elements that measure themselves is a walk, which nothing
	# here writes for an arm (edges' `unwalkable_arm`): such a variant is
	# declined, where Python places what follows it (26.1877).
	if not fixed:
		return None
	return (f"(* {size} {many})", None if check is None else
	        f"({prefix}_each Msg {start} {many} {size} {check})")


@dataclass(frozen=True)
class Chosen:
	"""A variant whose every arm is measured: its accessors, how many bytes
	the arm selected takes, and what `validate` asks of it, or None where an
	arm states what this does not check."""

	text: str
	span: str
	check: str | None


def _variant(prefix: str, struct: ResolvedStruct, variant: Placement,
		at: str, ask: str, structs: dict[str, ResolvedStruct],
		extents: set[str], validated: set[str], enums: set[str],
		read: Mapping[str, str],
		constants: dict[str, int], names: Names,
		framed: set[str], env: object,
		closed: dict[str, list[int]],
		schema: ast.Schema | None = None) -> Chosen | None:
	"""A variant at `at` whose arms are each one struct, one integer, a
	fixed count of them, or a run of bytes, or reserved, or nothing; None
	where an arm is anything else. `ask` reads its discriminant. An
	integer's order may be a marker's, `schema` saying which (26.1641).

	One that states its size is a window: its arm is read in a message cut
	where the window ends, `name:frame`, which its struct's functions are
	handed too, since what runs to the frame's end ends there."""
	if variant.attrs:
		return None
	stated = variant.sized_by is not None or variant.size_expr is not None \
		or variant.size_ast is not None
	window = ""
	if stated:
		measured = variant.length_ast or variant.size_ast
		said: str | None = None
		if measured is not None:
			said = _size(prefix, struct, measured, read, at, constants)
		elif variant.sized_by == "remaining":
			said = f"(max 0 (- (length Msg) At {at}))"
		elif variant.sized_by in read:
			said = f"(max 0 (min {LEAF_MAX} {read[variant.sized_by or '']}))"
		if said is None:
			return None
		window    = names.name("S", said, f"the size of {variant.name}")
		validated = validated | framed
	local = f"{_member(prefix, struct.name, variant.name)}"
	named = [str(arm.value) for arm in variant.arm_cases
	         if arm.value is not None]
	texts, sizes, checks = [f"# {variant.path} at {at}: which arm"
	                        f" `{variant.chosen_by}` selects."], [], []
	# Arms of one width are that width where none is chosen too: what follows
	# stands at one place for every reader (26.1885).
	last, refused = str(variant.size_bits // BITS_PER_BYTE
	                    if variant.is_fixed_size else
	                    "V" if takes_what_remains(variant) else 0), "NIL"
	# A discriminant no `case` names is refused where no arm takes it, a
	# variant with no `default` as one with `default: error`, as Python's
	# `validate` refuses it (`unmatched_values_pass`): ICMP's body.
	whole = True
	for arm, member in arm_members(struct, variant):
		test = "T" if arm.value is None else f"(= V {arm.value})"
		if member is None:
			# `opaque`: the window, whatever is in it, which Python asks
			# nothing of but to fit the frame, as the window is asked to
			# below. Outside a window it is no shape a variant has here.
			if arm.opaque and not stated:
				return None
			if arm.opaque:
				if arm.value is None:
					last, refused = window, "T"
				else:
					sizes.append(f"({test} {window})")
					checks.append(f"({test} T)")
				continue
			# `default: error`: no arm, no bytes, and a refusal.
			if arm.value is not None:
				sizes.append(
					f"({test} {'V' if takes_what_remains(variant) else 0})")
				checks.append(f"({test} NIL)")
			continue
		name   = f"{_member(prefix, struct.name, c_name(local_name(struct, member)))}"
		chosen = (f"(= {ask} {arm.value})" if arm.value is not None else
		          f"(not (member {ask} '({' '.join(named)})))"
		          if named else "T")
		# An arm a later version added is no bytes and no refusal in a
		# message older than it (26.424, 26.947).
		aged: str | None = None
		if member.since is not None and not stated and _versioned(member) \
				and member.version_field in read:
			aged   = f"(>= {read[member.version_field or '']} {member.since})"
			chosen = f"(and {chosen} {aged})"
			member = replace(member, since=None, attrs=tuple(
				attr for attr in member.attrs if attr.name != "since"))
		inner  = structs.get(member.type_name or "")
		room   = f"(- (length Msg) At {at})"
		plain  = member.array_count is None and member.sized_by is None \
			and member.size_expr is None and member.repeat_while is None \
			and not member.delimiters \
			and member.located is None and member.codec is None \
			and member.since is None and member.pinned_bits is None
		ask_of: str | None = None
		marked = (_marked(schema, struct, member, env)
		          if schema is not None and member.scalar is not None
		          else None)
		taken = (None if plain or member.scalar is None
		         or {attr.name for attr in member.attrs} - STATED
		         or member.scalar.bits != 8 else
		         _run_length(prefix, struct, member, read, at, constants))
		walked = (_arm_run(prefix, struct, member, inner, at, read, structs,
		                   extents, validated, constants, window)
		          if inner is not None and not plain
		          and member.located is None else None)
		# In a window the message is cut there, and Python's is not.
		if inner is not None and member.located is not None and not stated:
			walked = _arm_elsewhere(prefix, struct, member, inner, read,
			                        validated, extents, constants)
		# Bytes to a delimiter, or a token set's word ended by one: the
		# scan a member of the struct is scanned by, from the arm, and
		# what Python's `validate` asks of the arm selected -- its
		# delimiter found where it is the arm's own, and what it states of
		# its bytes (26.1692). No getter: the arm is asked, not read.
		words = {decl.name: decl for decl in schema.token_sets()} \
			if schema is not None else {}
		spelled_as = (_spelled(prefix, words[member.type_name or ""],
		                       getattr(env, "token_sets")[member.type_name or ""])
		              if member.type_name in words else None)
		bytes_of = replace(member, type_name="u8") \
			if spelled_as is not None else member
		scanned = (_scanned(prefix, struct, bytes_of, at)
		           if walked is None and member.delimiters
		           and member.kind == "field" and member.radix is None
		           and bytes_of.type_name == "u8" else None)
		if scanned is not None:
			scan  = scanned[1]
			size  = (f"(let S {scan} (+ (car S) (cdr S)))"
			         if member.delimiter_consumed else f"(let S {scan} (car S))")
			asks  = _run_checks(prefix, struct, bytes_of, at, "(car S)", structs,
			                    validated)
			if asks is None:
				return None
			found = ([*(["(gt0 (cdr S))"] if must_be_terminated(bytes_of) else []),
			          *(one.strip() for one in asks)])
			if spelled_as is not None:
				found.append(spelled_as.strip()
				             % f"(head (car S) (nth Msg (inc (+ At {at}))))")
			ask_of = f"(let S {scan} (and (>= {room} {size}) {' '.join(found)}))"
		elif walked is not None:
			size, ask_of = walked
		elif taken is not None:
			# Bytes, as many as a length says or the frame holds: the list
			# where this is the arm, and `:len`, the length said, NIL where
			# another is. An empty list is NIL too.
			# Longer than the variant's stated size, it is no arm (26.2092).
			fits = f" (>= {window} ({name}:len Msg At))" \
				if window and member.sized_by != "remaining" else ""
			texts.append(f"(de {name}:len (Msg At)\n\t(default At 0)\n"
			             f"\t(and {chosen} (max 0 {taken})) )\n"
			             f"(de {name} (Msg At)\n\t(default At 0)\n"
			             f"\t(and {chosen}{fits} (head ({name}:len Msg At)"
			             f" (nth Msg (inc (+ At {at}))))) )")
			size   = f"(max 0 {taken})"
			asks   = _run_checks(prefix, struct, member, at, size, structs,
			                     validated)
			# No more than its `max` (26.1803), of the window it is in.
			if asks is not None and member.remaining_cap is not None:
				asks = [f"(<= {window or size} {member.remaining_cap})", *asks]
			ask_of = None if asks is None else (
				f"(and (>= {room} {size}) {' '.join(one.strip() for one in asks)})"
				if asks else f"(>= {room} {size})")
		elif not plain and not (member.array_count is not None
		                        and member.scalar is not None
		                        and member.scalar.bits in (16, 32, 64)):
			return None
		elif inner is not None and member.kind == "field" \
				and not member.attrs:
			given = _handed(prefix, struct, member, inner, read, constants)
			if given is None:
				return None
			if inner.layout.is_fixed_size \
					and inner.layout.size_bytes is not None:
				size = str(inner.layout.size_bytes)
				fits = f"(>= {room} {size})"
			elif inner.name in extents:
				size = f"({prefix}_{inner.name}:extent Msg (+ At {at}){given})"
				fits = (f"(>= {room} {size}) (>= {size}"
				        f" {size_floor(structs, inner.name)})")
			elif stated:
				# In a window the arm is the window, whatever its struct
				# would measure: PNG's chunk bodies, some of which this
				# file cannot measure alone.
				size = window
			else:
				return None
			if stated:
				# The arm is the window: whole in the frame, and no shorter
				# than the struct can be. Whether the struct it holds ends
				# inside it is `validate`'s to say.
				floor = (inner.layout.size_bytes if inner.layout.is_fixed_size
				         else size_floor(structs, inner.name))
				fits  = (f"(= (length Msg) (+ At {at} {window}))"
				         f" (>= {window} {floor})")
			texts.append(f"(de {name} (Msg At)\n\t(default At 0)\n"
			             f"\t(and {chosen} {fits} (+ At {at})) )")
			if inner.name in validated:
				ask_of = (f"(and ({name} Msg At)"
				          f" ({prefix}_{inner.name}_validate Msg (+ At {at}){given}))")
		elif member.kind == "reserved" and member.size_bits % 8 == 0 \
				and member.size_max_bits == member.size_bits:
			size = str(member.size_bits // 8)
			# In the frame, and what its policy says of its bytes, as
			# Python asks of the arm selected: edges' `arm_holder`, a pad.
			held = _reserved(prefix, member, at, 0)
			if held is not None:
				ask_of = (f"(and (>= {room} {size}) {held})" if held
				          else f"(>= {room} {size})")
		elif member.kind == "field" and member.scalar is not None \
				and member.scalar.kind in (ScalarKind.UINT, ScalarKind.SINT) \
				and not member.scalar.is_bcd and not member.scalar.frac_bits \
				and member.scalar.bits in (8, 16, 24, 32, 40, 48, 56, 64) \
				and member.size_bits == member.scalar.bits \
				and member.varint is None and member.radix is None \
				and not (member.peek or member.skip or member.trimmed) \
				and (member.scalar.bits == 8
				     or _order(member) in ("big", "little")
				     or marked is not None):
			width = member.scalar.bits // BITS_PER_BYTE
			size  = str(width)
			order = "le" if _order(member) == "little" else "be"
			load  = f"({prefix}_read_{order} Msg (+ At {at}) {width})"
			if member.scalar.signed:
				load = f"({prefix}_signed {load} {width})"
			if marked is not None:
				# In the order its marker states, as the struct's own
				# fields read: EXIF's entry, in the file's (26.1641).
				load = _getter(prefix, struct, member, at, marked)[1]
			texts.append(f"(de {name} (Msg At)\n\t(default At 0)\n"
			             f"\t(and {chosen} (>= {room} {width}) {load}) )")
			held_to = _constraints(struct, member, env)
			members = closed.get(member.type_name or "") \
				if member.type_name in enums else []
			if held_to is not None and members is not None and not \
					{attr.name for attr in member.attrs} - set(CHECKED):
				compare = {"must_eq": "=", "min": ">=", "max": "<="}
				tests = [f"({compare[kind]} B {value})"
				         for kind, value in held_to]
				if members:
					tests.append(f"(member B '({' '.join(map(str, members))}))")
				ask_of = (f"({name} Msg At)" if not tests else
				          f"(let B ({name} Msg At) (and B {' '.join(tests)}))")
		elif member.kind == "field" and member.scalar is not None \
				and member.scalar.kind in (ScalarKind.UINT, ScalarKind.SINT) \
				and not member.scalar.is_bcd and not member.scalar.frac_bits \
				and member.scalar.bits in (16, 32, 64) \
				and member.array_count is not None \
				and member.sized_by is None and member.size_expr is None \
				and member.repeat_while is None and not member.delimiters \
				and member.varint is None and member.radix is None \
				and not member.attrs \
				and not (member.peek or member.skip or member.trimmed) \
				and (_order(member) in ("big", "little") or marked is not None):
			# A fixed count of integers wider than a byte, EXIF's `u16
			# shorts[2]`: `:count` and `:value`, element I, NIL where another
			# arm is or I is outside (26.1641).
			width = member.scalar.bits // BITS_PER_BYTE
			count = member.array_count
			size  = str(width * count)
			value = _getter(prefix, struct, member, f"(+ {at} (* I {width}))",
			                marked)[1]
			texts.append(f"(de {name}:count (Msg At)\n\t(default At 0)\n"
			             f"\t(and {chosen} {count}) )\n"
			             f"(de {name}:value (Msg At I)\n\t(default At 0)\n"
			             f"\t(and {chosen} (>= I 0) (< I {count}) {value}) )")
			ask_of = f"(>= {room} {size})"
		else:
			return None
		if aged is not None:
			size   = f"(if {aged} {size} 0)"
			ask_of = None if ask_of is None else f"(or (not {aged}) {ask_of})"
		whole = whole and ask_of is not None
		if arm.value is None:
			last, refused = size, ask_of or "NIL"
		else:
			sizes.append(f"({test} {size})")
			checks.append(f"({test} {ask_of})")
	if stated:
		# Each function asks of the window what it would of the frame.
		end = f"(+ At {at} {window})"
		cut = f"(head {end} Msg)"

		def inside_it(found: "re.Match[str]") -> str:
			return (found[1] + _cut(prefix, "Fr", end, "\n\t\t"
			        + re.sub(r"\bMsg\b", "Fr", found[2])) + " )")
		texts = [re.sub(
			r"(?s)(\(de \S+ \(Msg At\)\n\t\(default At 0\)\n\t)(.*?) \)(?=\n\(de |\Z)",
			inside_it, text) for text in texts]
		texts.append(f"(de {local}:frame (Msg At)\n\t(default At 0)\n"
		             f"\t{cut} )")
		texts.append(f"(de {local}:span (Msg At)\n\t(default At 0)\n"
		             f"\t(+ 0 {window}) )")
		inside = re.sub(r"\bMsg\b", "Fr",
		                f"(cond {' '.join(checks)} (T {refused}))")
		return Chosen("\n".join(texts), window, (
			f"(and (>= (- (length Msg) At {at}) {window})"
			f" (let V {ask} {_cut(prefix, 'Fr', end, ' ' + inside)}))")
			if whole else None)
	texts.append(f"(de {local}:span (Msg At)\n\t(default At 0)\n"
	             f"\t(let V {ask}\n\t\t(cond {' '.join(sizes)} (T {last})) ) )")
	return Chosen("\n".join(texts),
	              f"(let V {ask} (cond {' '.join(sizes)} (T {last})))",
	              f"(let V {ask} (cond {' '.join(checks)} (T {refused})))"
	              if whole else None)


def _argument(name: str) -> str:
	"""A builder's argument for a member: capitalised, as PicoLisp's
	locals are, and never `T`, which PicoLisp will not rebind."""
	arg = name.capitalize()
	return "T_" if arg == "T" else arg


def _builder(prefix: str, struct: ResolvedStruct, ruled: set[str],
		enums: set[str], validated: bool = False,
		attributed: set[str] | None = None,
		schema: ast.Schema | None = None, env: object = None) -> str:
	"""`<s>_build`: the arguments in schema order, the message as a list
	of bytes -- or NIL where the Python builder raises: a value wider than
	its field, a run longer than its length field can say. A length a run
	states is written from the run and is no argument, as there.

	Only for a struct of plain integers and byte runs sized by one of its
	fields or running to its end, with no constraint, enum or `when` to
	check: the Python builder validates what it wrote, and this has no
	validate for anything more.

	A byte order a marker states (8.3) is written as it says: the marker
	from its argument, as its bytes stand, and each member it governs in
	the order that value says, or the order an argument typed by a marker
	says -- `Arg_order` for a pcap record, first, as Python's `arg_order`.
	A member of fixed value there is written as the schema's, and is no
	argument: TIFF's `magic`, as in C and Python (26.1007)."""
	why = f"# No builder for {struct.name}: "
	if struct.name in ruled:
		return why + "a `when` reads it."
	if (attributed or set()) - {"endian"}:
		return why + "it carries an attribute of its own."
	direct = [held for held in struct.layout.placements
	          if held.path == f"{struct.name}.{held.name}"]
	sizing = {held.sized_by: held.name for held in direct
	          if held.sized_by not in (None, "remaining")
	          and held.array_count is None}
	args: list[str] = []
	checks: list[str] = []
	parts: list[str] = []
	# The members of a byte several share, as `(value, bits)`, until they
	# fill whole bytes.
	packed: list[tuple[str, int]] = []
	# Whether the marker says little-endian, by the name a member's marker
	# is (26.1609's getters read the same).
	little: dict[str, str] = {}
	for index, held in enumerate(direct):
		scalar = held.scalar
		decl = next((one for one in (schema.decls if schema else ())
		             if isinstance(one, ast.EndianMarkerDecl)
		             and one.name == held.type_name), None)
		# The marker, or an argument typed by one: one of its values, the
		# first written big-endian as it stands.
		if decl is not None and scalar is not None \
				and (held.kind == "marker" or held.parameter) \
				and {attr.name for attr in held.attrs} <= {"stream"}:
			values = " ".join(str(one) for one in
			                  marker_literals(decl, "little", env)
			                  + marker_literals(decl, "big", env))
			lows = " ".join(str(one) for one in
			                marker_literals(decl, "little", env))
			arg = f"Arg_{held.name}" if held.parameter \
				else _argument(held.name)
			little[held.name] = f"(member {arg} '({lows}))"
			if held.parameter:
				args.insert(0, arg)
				continue
			args.append(arg)
			checks.append(f"(member {arg} '({values}))")
			parts.append(f"({prefix}_write_be {arg}"
			             f" {scalar.bits // BITS_PER_BYTE})")
			continue
		# A pad, a reserved run, a region: none is an argument Python
		# takes as bytes (edges' `pad_random(2, 6)`, refused there).
		if held.kind == "tlv" and validated and not packed:
			# Its items one after another, as `:write` makes each; `validate`
			# walks them, and holds an `end` tag to standing before what
			# follows (26.1961).
			arg = _argument(held.name)
			args.append(arg)
			checks.append(f"(lst? {arg})")
			parts.append(arg)
			continue
		if held.kind != "field" or held.peek:
			return why + f"`{held.name}` is not a member this builds."
		chosen = little.get(held.marker or "") \
			if held.marker is not None else None
		if held.marker is not None and scalar is not None \
				and scalar.bits > BITS_PER_BYTE and chosen is None \
				and not held.parameter:
			return why + f"`{held.name}` is in an order this cannot say."
		width = (scalar.bits // BITS_PER_BYTE) if scalar is not None else 0
		order = "le" if _order(held) == "little" else "be"

		def write(value: str, width: int = width) -> str:
			"""`value` written `width` bytes wide in this member's order."""
			if chosen is None or width == 1:
				return f"({prefix}_write_{order} {value} {width})"
			return (f"(if {chosen} ({prefix}_write_le {value} {width})"
			        f" ({prefix}_write_be {value} {width}))")
		pinned = next((attr.value.value for attr in held.attrs
		               if attr.name == "must_eq"
		               and isinstance(attr.value, ast.IntLiteral)), None)
		if chosen is not None and pinned is not None and scalar is not None \
				and {attr.name for attr in held.attrs} == {"must_eq"} \
				and _readable(struct, held, True) is None:
			parts.append(write(str(pinned)))
			continue
		# A check this file's `validate` asks is asked of what was built,
		# as Python validates what it wrote; any other is not built.
		# Any other attribute declines: `[holds]` (edges) asks a check of
		# what a run holds, and a list of the ones to fear is a list that
		# misses the next.
		stated = {attr.name for attr in held.attrs}
		# An enum's membership is `validate`'s to ask, so an enum member
		# is built where what was built is validated, as any check is.
		if stated - set(CHECKED) \
				or (held.type_name in enums and not validated) \
				or (stated & set(CHECKED) and not validated):
			return why + f"`{held.name}` states what this does not build."
		arg = _argument(held.name)
		if held.sized_by is not None and held.array_count is None \
				and scalar is not None and scalar.bits == 8 \
				and held.type_name == "u8" \
				and held.element_bits == 8 and held.size_expr is None \
				and not held.delimiters:
			if held.sized_by == "remaining" and index != len(direct) - 1:
				return why + f"`{held.name}` runs to the end before a member."
			args.append(arg)
			checks.append(f"(lst? {arg})")
			# `[remaining] max 256`: a run held to a cap is refused past it.
			if held.remaining_cap is not None:
				checks.append(f"(<= (length {arg}) {held.remaining_cap})")
			parts.append(arg)
			continue
		if _readable(struct, held, chosen is not None) is not None \
				or scalar is None:
			return why + f"`{held.name}` is not a member this builds."
		if packed or _in_bits(held):
			if held.shares_byte \
					or held.bit_order is None or chosen is not None:
				return why + f"`{held.name}` is not a member this builds."
			low, high = ((-(1 << (scalar.bits - 1)),
			              (1 << (scalar.bits - 1)) - 1) if scalar.signed
			             else (0, (1 << scalar.bits) - 1))
			if held.name in sizing:
				# The length of its run, as one of whole bytes is.
				arg = f"(length {_argument(sizing[held.name])})"
				checks.append(f"(<= {arg} {high})")
			else:
				args.append(arg)
				checks.append(f"(num? {arg}) (>= {arg} {low}) (<= {arg} {high})")
			packed.append((f"(if (lt0 {arg}) (+ {arg} {1 << scalar.bits}) {arg})"
			               if scalar.signed else arg, scalar.bits))
			total = sum(bits for _, bits in packed)
			if total % BITS_PER_BYTE:
				continue
			# Bit 0 is the most significant of the first byte, or the least.
			msb, taken, terms = held.bit_order is ast.BitOrder.MSB_FIRST, 0, []
			for value, bits in packed:
				by = total - taken - bits if msb else taken
				terms.append(f"(>> {-by} {value})" if by else value)
				taken += bits
			parts.append(f"({prefix}_write_{'be' if msb else 'le'}"
			             f" (+ {' '.join(terms)}) {total // BITS_PER_BYTE})"
			             if len(terms) > 1 else
			             f"({prefix}_write_{'be' if msb else 'le'}"
			             f" {terms[0]} {total // BITS_PER_BYTE})")
			packed = []
			continue
		if held.name in sizing:
			run = _argument(sizing[held.name])
			checks.append(f"(<= (length {run}) {(1 << scalar.bits) - 1})")
			parts.append(write(f"(length {run})"))
			continue
		low, high = ((-(1 << (scalar.bits - 1)), (1 << (scalar.bits - 1)) - 1)
		             if scalar.signed else (0, (1 << scalar.bits) - 1))
		args.append(arg)
		checks.append(f"(num? {arg}) (>= {arg} {low}) (<= {arg} {high})")
		parts.append(write(arg))
	if packed:
		return why + "its last byte is not whole."
	if set(sizing) - {held.name for held in direct}:
		return why + "a run is sized by something not its own field."
	built = f"(append {' '.join(parts)})"
	if validated:
		built = (f"(let R {built}\n"
		         f"\t\t\t(and ({prefix}_{struct.name}_validate R) R) )")
	return (f"# {struct.name}, from its members in schema order; NIL where a"
	        " value does not fit" + (" or what was built does not validate"
	                                 if validated else "") + ".\n"
	        f"(de {prefix}_{struct.name}_build ({' '.join(args)})\n"
	        f"\t(and {' '.join(checks) or 'T'}\n"
	        f"\t\t{built} ) )")


def _join(prefix: str, struct: ResolvedStruct, joined: Joined, text: str,
		constants: Mapping[str, int]) -> str:
	"""`<run>:join`: of each element of the run meeting the condition, the
	byte run it takes, in order, as a list; NIL past the `[max]`, as the
	others refuse there -- and, as for any run of bytes, where it is empty.

	It walks the run once, the elements' offsets as its `:count` finds
	them, so it reads what that reads; and the condition and the take go
	through the element's own getters, so a join this file cannot read is
	said, not guessed."""
	run     = joined.run
	element = joined.element
	local   = _member(prefix, struct.name, run.name)
	why     = f"# No join for {run.path}: "
	counted = re.search(rf"\(de {re.escape(local)}:count \(Msg At\)\n"
	                    r"\t\(default At 0\)\n\t\(let \((.*)\)\n"
	                    r"\t\t\(length \(car (V_\d+)\)\) \) \)", text)
	if counted is None:
		return why + "this file does not walk the run."
	# What the condition reads of an element, by its own getters.
	reads: dict[str, str] = {}
	for held in element.layout.placements:
		if held.path != f"{element.name}.{held.name}":
			continue
		name = _member(prefix, element.name, held.name)
		for function, call in ((f"{name}:word", f"({name}:word Msg E)"),
		                       (name, f"({name} Msg E)")):
			if f"(de {function} (Msg At)" in text:
				reads.setdefault(held.name, call)
	test = "T" if joined.condition is None else \
		_truth(joined.condition, reads, constants)
	if test is None:
		return why + "its condition reads what this file does not."
	take = _member(prefix, element.name,
	               c_name(local_name(element, joined.take)))
	if f"(de {take} (Msg At)" not in text:
		return why + f"it takes `{joined.take.path}`, which this file does not read."
	return (f"# {run.path}: of each element meeting the join's condition, its"
	        f" `{joined.take.name}`, in order; NIL past {joined.most} bytes"
	        " (26.1508).\n"
	        f"(de {local}:join (Msg At)\n"
	        "\t(default At 0)\n"
	        f"\t(let ({counted[1]}  Out NIL  Len 0)\n"
	        f"\t\t(for E (car {counted[2]})\n"
	        f"\t\t\t(when {test}\n"
	        f"\t\t\t\t(let Take ({take} Msg E)\n"
	        "\t\t\t\t\t(inc 'Len (length Take))\n"
	        "\t\t\t\t\t(push 'Out Take) ) ) )\n"
	        f"\t\t(and (<= Len {joined.most}) (apply append (flip Out))) ) )")


#: Whether this schema states a `follow`: a struct reached through its
#: pointer is read in the whole message, which a `[holds]` run or an arm's
#: window would otherwise have cut short, so those bind it as `_whole`.
_followed: list[bool] = [False]


def _whole(prefix: str) -> str:
	"""What a frame cut short binds ahead of `M` or `Fr`: the whole
	message, where a `follow` may read past the frame (26.1690)."""
	return f"{prefix}_whole (or {prefix}_whole Msg)  " if _followed[0] else ""


def _cut(prefix: str, name: str, end: str, body: str) -> str:
	"""`body` with `name` bound to the message cut short at `end`: by
	`<p>_cut`, which ends the message there for the call (26.1726), or a
	copy where a `follow` may read the whole message past the frame."""
	if _followed[0]:
		return f"(let {_bound(prefix, name, f'(head {end} Msg)')}{body} )"
	return f"({prefix}_cut Msg {end} '(({name}){body}))"


def _within(text: str, prefix: str,
		structs: dict[str, ResolvedStruct]) -> str:
	"""`text` with a struct that counts elements of maybe no bytes asked over
	its own bytes, where another struct holds it.

	An element that would begin where the frame has ended is refused, and a
	carried struct's frame is its own bytes: a count of empty ones behind
	which the message goes on is whole in a struct that stands alone and not
	in one that is carried (26.1925). A frame already cut -- a `[holds]` run's
	`M` or an arm's window `Fr` -- is its own."""
	for struct in structs.values():
		if not any(member.array_count is not None or data_sized(member)
		           for member in own_members(struct)
		           if (inner := structs.get(member.type_name or ""))
		           is not None and not inner.layout.is_fixed_size
		           and not size_floor(structs, inner.name)
		           # Whose floor is not known, and is no nought.
		           and not is_recursive(structs, inner.name)):
			continue
		name  = f"{prefix}_{struct.name}"
		taken = re.search(rf"(?m)^\(de {re.escape(name)}_validate"
		                  r" \(Msg At([^)]*)\)", text)
		if taken is None or f"(de {name}:extent (Msg At" not in text:
			continue
		called = re.escape(f"{name}_validate")
		moved  = re.sub(rf"(?<!\(de )\b{called}(?= Msg| \(cons Msg| M O| M A|\)| '|$)",
		                f"{name}_validate:within", text)
		if moved == text:
			continue
		body = _cut(prefix, "Fr",
		            f"(+ At ({name}:extent Msg At{taken[1]}))",
		            f" ({name}_validate Fr At{taken[1]})")
		text = moved + (
			f"\n# {struct.name}'s verdict where another struct holds it.\n"
			f"(de {name}_validate:within (Msg At{taken[1]})\n"
			f"\t(default At 0)\n\t{body} )\n")
	return text


def _bound(prefix: str, name: str, value: str) -> str:
	"""`let`'s binding of `name` to a frame cut short, the whole message
	beside it where a `follow` may read past it."""
	return f"({_whole(prefix)}{name} {value})" if _followed[0] \
		else f"{name} {value}"


def _chain(prefix: str, schema: ast.Schema,
		structs: dict[str, ResolvedStruct], struct: ResolvedStruct,
		text: str, constants: Mapping[str, int]) -> tuple[str, str] | str:
	"""`<run>:follow`, the chain a pointer at the end of the run starts, as
	Python's `_follow` walks it (26.1475, 26.1690), and the call `validate`
	asks; or why this file does not walk it.

	Through the whole message, each pointer strictly backward of the
	element holding it, at most `hops` of them and `total` bytes of the
	elements that are no pointer: behind a pointer the run has to be there,
	each element whole by its own `validate`, and to end. dnsname's `name`
	asked it, and the eleven structs holding a name had no `validate`."""
	held = follow_of(schema, structs, struct)
	if held is None:
		return "a `follow` this file cannot place"
	run     = held.run
	element = held.element
	local   = _member(prefix, struct.name, run.name)
	# The run as its own accessors walk it, from where it sits in the
	# struct: Python's `_next` walks it so, at each place the chain reaches.
	more = f"{local}:more"
	fixed = element.layout.is_fixed_size and element.layout.size_bytes
	size = (str(element.layout.size_bytes) if fixed
	        else f"'{prefix}_{element.name}:extent")
	if run.repeat_ast is None or run.repeat_or_end or run.arguments \
			or run.offset_bits is None or run.offset_bits % BITS_PER_BYTE \
			or f"(de {more} (Msg At Next)" not in text \
			or not fixed and f"(de {size[1:]} (Msg At)" not in text:
		return "its run is not one this file walks to its condition"
	at, cap = str(run.offset_bits // BITS_PER_BYTE), str(run.repeat_cap or "NIL")
	def measure(at: str) -> str:
		return size if size.isdigit() else f"({size.lstrip(chr(39))} Fr {at})"

	valid = f"{prefix}_{element.name}_validate"
	if f"(de {valid} (Msg At)" not in text:
		return f"`{element.name}` has no validate here"
	# What the condition and the offset read of an element, by its getters.
	reads: dict[str, str] = {}
	signed = False
	for placement in element.layout.placements:
		getter = _member(prefix, element.name,
		                 c_name(local_name(element, placement)))
		if f"(de {getter} (Msg At)" in text:
			reads[placement.path.partition(".")[2]] = f"({getter} Fr @E@)"
			signed = signed or bool(placement.scalar and placement.scalar.signed)
	if signed:
		return "an element reads a signed number, which its shifts would not"
	condition = _truth(held.condition_expr, reads, constants, True) \
		if held.condition_expr is not None else None
	offset = _truth(held.offset_expr, reads, constants, True, amount=True) \
		if held.offset_expr is not None else None
	if condition is None or offset is None:
		return "its condition or its offset reads what this file does not"
	# The run's own condition, of the last element: behind a pointer, one
	# that would go on has not ended.
	going = f"({more} Fr Last (+ Last {measure('Last')}))"
	return (f"# {run.path} is followed (26.1475): a pointer strictly backward"
	        f" of its element, at most {held.hops} of them and {held.total}"
	        " bytes behind them, through the whole message.\n"
	        f"(de {local}:follow (Msg At)\n"
	        "\t(default At 0)\n"
	        f"\t(let (W (or {prefix}_whole Msg)  Fr Msg  To At  Hops 0  Total 0"
	        "  Ok T  Go T)\n"
	        "\t\t(while (and Ok Go)\n"
	        f"\t\t\t(let (Found ({prefix}_while Fr (+ To {at}) {size} '{more}"
	        f" {cap})  Last NIL)\n"
	        "\t\t\t\t(for E (car Found)\n"
	        "\t\t\t\t\t(when Ok\n"
	        f"\t\t\t\t\t\t(let S {measure('E')}\n"
	        "\t\t\t\t\t\t\t(when (and (> Hops 0)\n"
	        f"\t\t\t\t\t\t\t\t\t(not ({valid} (head (+ E S) Fr) E)) )\n"
	        "\t\t\t\t\t\t\t\t(off Ok) )\n"
	        f"\t\t\t\t\t\t\t(unless {condition.replace('@E@', 'E')}\n"
	        "\t\t\t\t\t\t\t\t(inc 'Total S)\n"
	        f"\t\t\t\t\t\t\t\t(when (> Total {held.total}) (off Ok)) ) )\n"
	        "\t\t\t\t\t\t(setq Last E) ) )\n"
	        "\t\t\t\t(cond\n"
	        "\t\t\t\t\t((not Ok))\n"
	        "\t\t\t\t\t((not Last) (when (> Hops 0) (off Ok)) (off Go))\n"
	        f"\t\t\t\t\t((and (> Hops 0) {going}) (off Ok))\n"
	        f"\t\t\t\t\t((not {condition.replace('@E@', 'Last')}) (off Go))\n"
	        f"\t\t\t\t\t(T (let Next {offset.replace('@E@', 'Last')}\n"
	        "\t\t\t\t\t\t(inc 'Hops)\n"
	        f"\t\t\t\t\t\t(if (or (>= Next Last) (> Hops {held.hops}))\n"
	        "\t\t\t\t\t\t\t(off Ok)\n"
	        "\t\t\t\t\t\t\t(setq To Next  Fr W) ) ) ) ) ) )\n"
	        "\t\tOk ) )"), f"({local}:follow Msg At)"


#: What a region may say that Python's `validate` asks nothing of: which
#: tag it is read behind, that it may be read unverified, how many bytes
#: decoding it may give, and its encoded size, which is its extent.
REGION_SAID = frozenset({"allow_unverified_read", "tag_order", "max", "size"})


def _region(prefix: str, struct: ResolvedStruct, region: Placement,
		read: Mapping[str, str], at: str, codecs: Mapping[str, object],
		structs: dict[str, ResolvedStruct], constants: dict[str, int]
		) -> tuple[str, str, list[str]] | None:
	"""A `coded` or `sealed` region as Python's `validate` asks it (26.776,
	26.1691): its text, how many bytes it takes, and its checks, `%s`
	standing for that many. Its interior is the codec's output, which
	nothing here decodes, and Python asks nothing of it either: a region of
	one size is its size, one whose codec has a closed form is its
	interior's extent put through the expansion and has to fit the frame,
	and one ended by a delimiter is the bytes to it, which has to be there.
	None for the rest -- an expansion with no closed form, a version's
	tail, a size the message states -- which Python measures otherwise or
	not at all."""
	local = _member(prefix, struct.name, region.name)
	if {attr.name for attr in region.attrs} - REGION_SAID:
		return None
	if region.delimiters:
		plain = replace(region, kind="field", type_name="u8",
		                scalar=lookup("u8"), element_bits=BITS_PER_BYTE,
		                codec=None, attrs=())
		scanned = _scanned(prefix, struct, plain, at)
		if scanned is None:
			return None
		text, scan = scanned
		return (f"# {region.path}: a {region.kind} region at {at}, the bytes"
		        f" to one of {list(region.delimiters)}\n{text}",
		        f"(let S {scan} (+ (car S) (cdr S)))" if plain.delimiter_consumed
		        else f"(car {scan})",
		        [f"\t\t(gt0 (cdr {scan}))"] if must_be_terminated(plain) else [])
	said = f"# {region.path}: a {region.kind} region at {at}, its interior the codec's"
	if region.is_fixed_size:
		if region.size_bits % BITS_PER_BYTE:
			return None
		return said, str(region.size_bits // BITS_PER_BYTE), []
	rule = region_extent(struct, region, codecs.get(region.type_name or ""),
	                     structs)
	if rule is None or rule.version is not None:
		return None
	terms = [str(rule.constant)]
	for member in rule.variable:
		if not member.element_bits or member.element_bits % BITS_PER_BYTE:
			return None
		# Where it starts asks only `remaining`, which one behind a length
		# the message chose has no place for here -- but the size the
		# message states for the region's own bytes (26.1498) starts where
		# the region does.
		if member.path == region.path:
			member = replace(member, attrs=(), offset_bits=None)
		own = member.path == region.path
		placed = member.offset_bits is not None \
			and member.offset_bits % BITS_PER_BYTE == 0
		if not placed and not own and (member.sized_by == "remaining" or re.search(
				r"\bremaining\b", expr_to_source(member.length_ast)
				if member.length_ast is not None else "")):
			return None
		# The interior names its region's codec; its length is the
		# member's own, read from outside the region.
		count = _run_length(prefix, struct, replace(member, codec=None), read,
		                    str((member.offset_bits or 0) // BITS_PER_BYTE)
		                    if placed and not own else at, constants)
		if count is None:
			return None
		width = (member.element_bits or 0) // BITS_PER_BYTE
		terms.append(count if width == 1 else f"(* {count} {width})")
	inner = f"(+ {' '.join(terms)})"
	# Python's `nonneg`, once, as its `_region_length` clamps.
	length = {
		"preserving": inner,
		"add": f"(+ {inner} {rule.add})",
		"ratio": f"(/ (* {inner} {rule.out}) {rule.into})",
		"padded": f"(* (/ (+ {inner} {rule.group_in - 1}) {rule.group_in})"
		          f" {rule.group_out})",
	}.get(rule.kind)
	if length is None:
		return None
	if rule.kind != "preserving" or rule.variable:
		length = f"(max 0 (min 4294967295 {length}))"
	return (f"{said}, {length} bytes\n"
	        f"(de {local}:span (Msg At)\n\t(default At 0)\n\t{length} )"), \
		length, [f"\t\t(>= (- (length Msg) At {at}) %s)"]


def _ruled(schema: ast.Schema, names: set[str]) -> set[str]:
	"""The structs some `when`, `invariant` or `follow` reads: `validate`
	asks each, which this slice does not, so they get none here. dnsname's
	`name` had one that took a pointer forward."""
	found: set[str] = set()
	for decl in schema.decls:
		if isinstance(decl, (ast.When, ast.Invariant, ast.Follow)):
			text = decl.span.source.text[decl.span.start:decl.span.end]
			found |= {word for word in re.findall(r"[A-Za-z_]\w*", text)
			          if word in names}
	return found


def _rules(prefix: str, schema: ast.Schema, struct: ResolvedStruct,
		read: Mapping[str, str], constants: Mapping[str, int],
		places: Mapping[str, str], reads: Mapping[str, Mapping[str, str]],
		structs: dict[str, ResolvedStruct], text: str,
		sizes: Mapping[str, str], chained: str | None = None
		) -> list[str] | None:
	"""What `validate` asks for the rules over this struct, or None where one
	asks what this does not. PicoLisp's integers have no width, so the
	arithmetic is the rule's own. A `warn` and a `note` refuse nothing
	(0051). `text` is what is written so far, which says what can be read.
	`chained`: the call that walks this struct's own `follow` (26.1690)."""
	found: list[str] = []
	asked_by = {rule.name for rule in messages(schema, struct.name)}
	for decl in schema.decls:
		if isinstance(decl, ast.Follow) and chained is not None \
				and paths_in(decl.run)[0].partition(".")[0] == struct.name:
			if chained:
				found.append(f"\t\t# {expr_to_source(decl.run)} is followed\n"
				             f"\t\t{chained}")
			continue
		# An invariant over sizes is a rule of `messages` too (26.897). Any
		# other, `s.total == s.a + s.b`, is one no reader asks, and a
		# `validate` answers for every check the schema states.
		if isinstance(decl, ast.Invariant) and \
				f"{decl.derived.replace('.', '_', 1)}_contradicted" in asked_by:
			continue
		if isinstance(decl, (ast.Invariant, ast.Follow)) and re.search(
				rf"(?<![\w.]){re.escape(struct.name)}(?!\w)",
				decl.span.source.text[decl.span.start:decl.span.end]):
			return None
	for rule in messages(schema, struct.name):
		if rule.severity is not ast.Severity.REFUSE:
			continue
		asked = _rule(prefix, schema, rule, struct, read, constants, places, reads,
		              structs, text, sizes)
		if asked is None:
			return None
		found.append(f"\t\t# {rule.name}\n\t\t(not {asked})")
	return found


def _messages(prefix: str, schema: ast.Schema, struct: ResolvedStruct,
		read: Mapping[str, str], constants: Mapping[str, int],
		places: Mapping[str, str], reads: Mapping[str, Mapping[str, str]],
		structs: dict[str, ResolvedStruct], text: str,
		sizes: Mapping[str, str]) -> str | None:
	"""`messages`, every rule over this struct whose predicate holds, by
	name, in declaration order and without stopping at the first (0051,
	26.1631): the other four answer it, and PicoLisp asked its `refuse`s
	in `validate` alone, so a `warn` or a `note` was said by no PicoLisp
	reader. None where a rule asks what this does not, or there is none."""
	held = messages(schema, struct.name)
	if not held:
		return None
	said = []
	for rule in held:
		asked = _rule(prefix, schema, rule, struct, read, constants, places, reads,
		              structs, text, sizes)
		if asked is None:
			return None
		said.append(f"\t\t(when {asked} (link \"{rule.name}\"))")
	return (f"# What the schema says of {struct.name}: the name of each rule"
	        " that holds.\n"
	        f"(de {prefix}_{struct.name}_messages (Msg At)\n"
	        f"\t(default At 0)\n\t(make\n" + "\n".join(said) + " ) )")


def _rule(prefix: str, schema: ast.Schema, rule: ast.When,
		struct: ResolvedStruct,
		read: Mapping[str, str], constants: Mapping[str, int],
		places: Mapping[str, str], reads: Mapping[str, Mapping[str, str]],
		structs: dict[str, ResolvedStruct], text: str,
		sizes: Mapping[str, str]) -> str | None:
	"""One rule's predicate as PicoLisp, true where it holds, or None."""
	expr, lifted = run_equalities(rule.expr, struct, structs, rule.name)
	known = {f"{struct.name}.{name}": call for name, call in read.items()}
	known["remaining"] = "(- (length Msg) At)"
	# Where the struct starts in its message, which a link is held past.
	known[f"offset({struct.name})"] = "At"
	known.update({f"size({struct.name}{'.' if name else ''}{name})": size
	              for name, size in sizes.items()})
	# And of a member of one size, which nothing here has to measure.
	for placement in struct.layout.placements:
		if placement.path == f"{struct.name}.{placement.name}" \
				and placement.kind == "field" and placement.since is None \
				and placement.size_bits % BITS_PER_BYTE == 0 \
				and placement.size_max_bits == placement.size_bits:
			known.setdefault(f"size({placement.path})",
			                 str(placement.size_bits // BITS_PER_BYTE))
	# And of a covered region, which is its members (26.2093).
	for placement in struct.layout.placements:
		if placement.kind != "authenticated":
			continue
		parts = (placement.size_bits // BITS_PER_BYTE, []) \
			if placement.is_fixed_size else \
			traverse.region_extent_parts(structs, struct, placement)
		taken = None if parts is None else [
			known.get(f"size({one.path})") for one in parts[1]]
		if parts is not None and taken is not None and all(taken):
			known.setdefault(f"size({placement.path})",
			                 f"(+ {' '.join([str(parts[0]), *map(str, taken)])})")
	# `sum(run)` of a run of bytes this file hands out, its bytes added
	# (26.1632): fuzznet's records refuse a first record naming a
	# predecessor by `sum(prev) != 0`, and had no `validate` here.
	for placement in struct.layout.placements:
		getter = f"{prefix}_{struct.name}_{placement.name}"
		if placement.path == f"{struct.name}.{placement.name}" \
				and placement.scalar is not None \
				and placement.scalar.bits == 8 and summed_width(placement) == 1 \
				and f"(de {getter}:len (Msg At)" in text \
				and f"(de {getter} (Msg At)" in text:
			known[f"sum({struct.name}.{placement.name})"] = \
				f"(apply + ({getter} Msg At) 0)"
		# And of a number's digits, its bytes as they stand (26.949): ustar's
		# checksum is over every field of its header.
		elif placement.path == f"{struct.name}.{placement.name}" \
				and placement.kind == "field" and placement.radix is not None \
				and placement.array_count is not None \
				and placement.offset_bits is not None \
				and placement.offset_bits % BITS_PER_BYTE == 0:
			known[f"sum({struct.name}.{placement.name})"] = (
				f"(apply + (head {placement.array_count} (nth Msg (inc (+ At"
				f" {placement.offset_bits // BITS_PER_BYTE})))) 0)")
	for name, held in lifted.items():
		said = _lifted(prefix, struct, held, known, constants, places,
		               reads, structs, text)
		if said is None:
			return None
		known[name] = said
	# A value the struct names (26.1056), by its definition.
	below = _signed(struct, structs, lifted)
	decl  = next((one for one in schema.structs() if one.name == struct.name),
	             None)
	for let in read_lets(structs, struct, decl) if decl is not None else []:
		assert decl is not None
		spelled = _let(prefix, struct, decl, let, read, constants)
		if spelled is not None:
			known[f"{struct.name}.{let.name}"] = spelled
			below |= let.type_ref.scalar is not None \
				and let.type_ref.scalar.signed
	return _truth(expr, known, constants, divides = not below)


def _lets(prefix: str, schema: ast.Schema, struct: ResolvedStruct,
		structs: dict[str, ResolvedStruct], read: Mapping[str, str],
		constants: Mapping[str, int]) -> list[str]:
	"""A getter to each value the struct names (26.1056), as the other four
	have: a rule or a size here read one, and a caller could not (26.1986)."""
	decl = next((one for one in schema.structs() if one.name == struct.name),
	            None)
	if decl is None:
		return []
	found    = []
	readable = read_lets(structs, struct, decl)
	for let in decl.lets:
		shown = f"# {struct.name}.{let.name}: {expr_to_source(let.written or let.expr)}"
		value = _let(prefix, struct, decl, let, read, constants) \
			if let in readable else None
		found.append(f"{shown}, which reads what is no number here."
		             if value is None else
		             f"{shown}\n(de {_member(prefix, struct.name, let.name)} (Msg At)\n"
		             f"\t(default At 0)\n\t{value} )")
	return found


class _Unread(Exception):
	"""A named value over a member this file does not read as a number."""


def _let(prefix: str, struct: ResolvedStruct, decl: ast.StructDecl,
		let: ast.Let, read: Mapping[str, str],
		constants: Mapping[str, int]) -> str | None:
	"""A named value's arithmetic as PicoLisp, or None where it reads what
	this does not: modulo 2^64 and then held to its width, a zero divisor
	and a shift of 64 or more giving 0, as every reader computes it. Each
	operand is a number below 2^64 that is not negative."""
	scalar = let.type_ref.scalar
	if scalar is None:
		return None
	mask, over = (1 << 64) - 1, 1 << 64
	ranges     = let_ranges(struct, decl)

	def held(name: str) -> str:
		if name not in read:
			raise _Unread(name)
		# Two's complement of what may be below zero, which `&` takes the
		# magnitude of.
		return f"(% (+ {read[name]} {over}) {over})" \
			if name not in ranges or ranges[name].lo < 0 else read[name]

	def binary(op: str, left: str, right: str) -> str:
		if op in ("/", "%"):
			return f"(let D {right} (if (=0 D) 0 ({op} {left} D)))"
		if op in ("<<", ">>"):
			by = "D" if op == ">>" else "(- D)"
			return (f"(let D {right} (if (>= D 64) 0"
			        f" (& {mask} (>> {by} {left}))))")
		if op == "-":
			return f"(% (+ (- {left} {right}) {over}) {over})"
		return f"(& {mask} ({OPERATORS[op]} {left} {right}))"

	def token(name: str, index: int) -> str:
		raise _Unread(name)

	def compare(op: str, left: str, right: str) -> str:
		return f"(if ({COMPARED[op]} {left} {right}) 1 0)"

	def element(source: str, index: str) -> str:
		call  = ast.with_elements(parsed(source))
		value = _element(prefix, struct, call, read, dict(constants)) \
			if isinstance(call, ast.Call) else None
		if value is None:
			raise _Unread(source)
		return f"(% (+ {value} {over}) {over})"

	spell = LetSpelling(
		read = held, literal = str, binary = binary, element = element,
		negate = lambda inner: f"(% (- {over} {inner}) {over})",
		invert = lambda inner: f"(- {mask} {inner})",
		compare = compare,
		lookup = lambda index, values: f"(let N {index} (if (> {len(values)} N)"
			" (get '(" + " ".join(map(str, values)) + ") (inc N)) 0))",
		# The sign bit flipped orders the 64-bit values as signed ones.
		compare_signed = lambda op, left, right: compare(
			op, f"(x| {left} {SIGNED_LIMIT})", f"(x| {right} {SIGNED_LIMIT})"),
		token = token)
	try:
		value = let_source(let.expr, spell, dict(constants), {}, ranges)
	except _Unread:
		return None
	bits = scalar.bits
	if not scalar.signed:
		return f"(& {(1 << bits) - 1} {value})"
	return (f"(let D (& {(1 << bits) - 1} {value})"
	        f" (if (>= D {1 << (bits - 1)}) (- D {1 << bits}) D))")


def _signed(struct: ResolvedStruct, structs: dict[str, ResolvedStruct],
		lifted: Mapping[str, object]) -> bool:
	"""Whether a rule may read a number below zero, by which PicoLisp's `/`
	rounds another way than the others'."""
	over = [struct, *(held.element for held in lifted.values()
	                  if isinstance(held, RunRule)),
	        *(one.holder for held in lifted.values()
	          if isinstance(held, RunRule) for one in held.inner)]
	return any(one.scalar is not None and one.scalar.signed
	           for held in over for one in held.layout.placements)


def _lifted(prefix: str, struct: ResolvedStruct, held: object,
		known: Mapping[str, str], constants: Mapping[str, int],
		places: Mapping[str, str], reads: Mapping[str, Mapping[str, str]],
		structs: dict[str, ResolvedStruct], text: str) -> str | None:
	"""What `run_equalities` took out of a rule, as a number: a run's bytes
	counted or compared, what the struct's own arm holds, or a rule over a
	run's elements."""
	def getter(owner: ResolvedStruct, placement: Placement) -> str | None:
		"""The function that hands out this member, where one is written."""
		name = _member(prefix, owner.name, c_name(local_name(owner, placement)))
		return name if re.search(rf"(?m)^\(de {re.escape(name)} \(Msg At\)$",
		                         text) else None

	def through(found: Positional, there: bool) -> str | None:
		"""A member of an arm where that arm is the one there, else 0."""
		assert found.arm is not None
		arm  = getter(found.element, found.arm)
		call = reads.get(found.holder.name, {}).get(found.member.name)
		if arm is None or call is None:
			return None
		if found.framed:
			# Over the run's own bytes, and where they are enough for one
			# (26.2009): their length, and not the message's that a reader
			# holds in `Ln`.
			value = "1" if there else \
				call.replace("(length Msg)", "(situ_len Msg)")
			return (f"(let (Msg ({arm} Msg At) At 0)"
			        f" (if (>= (situ_len Msg) {found.holder.layout.size_bytes})"
			        f" {value} 0))")
		return (f"(if ({arm} Msg At) 1 0)" if there else
		        f"(let At ({arm} Msg At) (if At {call} 0))")

	if isinstance(held, ArmRead):
		return through(held.found, held.there)
	if isinstance(held, RunLength):
		name = getter(struct, held.run)
		return None if name is None or not _bytes(held.run) \
			else f"(length ({name} Msg At))"
	if isinstance(held, RunMatches):
		name = getter(struct, held.run)
		return None if name is None else \
			f"(if ({prefix}_word:{c_name(held.grammar)} ({name} Msg At)) 1 0)"
	if isinstance(held, RunEquality):
		one, two = getter(struct, held.left), getter(struct, held.right)
		if one is None or two is None:
			return None
		same = f"(= ({one} Msg At) ({two} Msg At))"
		return f"(if {same if held.equal else f'(not {same})'} 1 0)"
	if not isinstance(held, RunRule):
		return None
	where = places.get(held.run.name) \
		if held.run.path == f"{struct.name}.{held.run.name}" else None
	over  = reads.get(held.element.name)
	if where is None or over is None:
		return None
	body = dict(over)
	# What the body reads of this struct, worked out once before the walk;
	# of an element by its position, with whether there is one.
	ahead: list[str] = []
	present: list[str] = []
	for at, asks in enumerate(held.outer):
		name  = f"Q{at}"
		found = positional(asks, struct, structs)
		if found is None:
			call = known.get(expr_to_source(asks))
			if call is None:
				return None
			ahead.append(f"{name} {call}")
		else:
			from_it = reads.get(found.element.name, {}).get(found.member.name) \
				if found.arm is None else through(found, False)
			inside  = places.get(found.run.name)
			if from_it is None or inside is None:
				return None
			there = "T" if found.arm is None else \
				f"(n0 {through(found, True)})"
			ahead += [f"{name}a (get {inside} {found.index + 1})",
			          f"{name}b (let At {name}a (and At {there}))",
			          f"{name} (let At {name}a (if At {from_it} 0))"]
			present.append(f"{name}b")
		body[f"{OUTER}{at}"] = name
	for at, arm in enumerate(held.inner):
		value, told = through(arm, False), through(arm, True)
		if value is None or told is None:
			return None
		body[f"{INNER}{at}"], body[f"{THERE}{at}"] = value, told
	kept = []
	for at, member in enumerate(held.prior):
		call = over.get(member.name)
		if call is None:
			return None
		kept.append(f"P{at} {call}")
		body[f"{PRIOR}{at}"] = f"P{at}"

	def asked(part: ast.Expr, amount: bool = False) -> str | None:
		divides = not _signed(held.element, structs, {"": held})
		said = _truth(part, body, constants, divides, amount)
		if said is None or not present:
			return said
		return (f"(if (and {' '.join(present)}) {said} 0)" if amount else
		        f"(and {' '.join(present)} {said})")

	stages = [asked(one, held.kind == "sum") for one in held.stages()] \
		if held.kind != "unique" else []
	if any(one is None for one in stages):
		return None
	said = stages[-1] if stages else ""
	if held.kind == "unique":
		key = over.get(held.key.name) if held.key is not None else None
		if held.key is not None and key is None and _bytes(held.key):
			name = getter(held.element, held.key)
			key  = None if name is None else f"({name} Msg At)"
		if key is None:
			return None
		answer = (f"(let Ks (mapcar '((At) {key}) {where})"
		          " (if (= (length Ks) (length (uniq Ks))) 1 0))")
	elif held.kind == "after":
		cases = " ".join(f"({at} {one})" for at, one in enumerate(stages))
		answer = (f"(let Kn 0 (for At {where}"
		          f" (when (case Kn {cases}) (inc 'Kn)))"
		          f" (if (= Kn {len(stages)}) 1 0))")
	elif kept:
		# Each beside the one before it, whose numbers are kept from it.
		none = "".join(f" {one.split(' ', 1)[0]} 0" for one in kept)
		every = "(>= (inc Kh) Kn)" if held.kind == "all" else "(gt0 Kh)"
		answer = (f"(let (Kn 0 Kh 0{none}) (for At {where}"
		          f" (and (gt0 Kn) {said} (inc 'Kh))"
		          f" (setq {' '.join(kept)}) (inc 'Kn)) "
		          + ("Kh)" if held.kind == "count" else f"(if {every} 1 0))"))
	elif held.kind == "at":
		answer = (f"(let At (get {where} {(held.index or 0) + 1})"
		          f" (if (and At {said}) 1 0))")
	else:
		answer = {
			"any": f"(if (find '((At) {said}) {where}) 1 0)",
			"all": f"(if (fully '((At) {said}) {where}) 1 0)",
			"count": f"(cnt '((At) {said}) {where})",
			"sum": f"(sum '((At) {said}) {where})"}[held.kind]
	return f"(let ({' '.join(ahead)}) {answer})" if ahead else answer


def _bytes(placement: Placement) -> bool:
	"""Whether this is a run of bytes, handed out as a list."""
	return placement.scalar is not None and placement.scalar.bits == 8 \
		and placement.radix is None and (
			placement.array_count is not None or bool(placement.delimiters)
			or placement.sized_by is not None
			or placement.size_expr is not None)


@dataclass(frozen=True)
class Nest:
	"""How a struct that can hold itself is bounded: how deep its extent is
	measured, how deep its `validate` follows, and what counts the levels."""

	measured: int
	followed: int
	#: What the counters' names end in: nothing where the schema has one
	#: cycle, and the cycle's first struct where it has more, as a level of
	#: one is none of another's.
	suffix: str = ""
	#: The structs of the cycle, itself among them.
	cycle: tuple[str, ...] = ()


def _nests(schema: ast.Schema, structs: dict[str, ResolvedStruct]
		) -> dict[str, Nest]:
	"""The structs that can hold themselves and how deep, where every one of
	a cycle states the same bounds: two of them are not what this writes.

	`[depth]` is the format's and `[limit]` this build's, which may be the
	only one stated (26.1047). An extent is measured to the format's, or one
	past the limit where the format sets none, and `validate` refuses past
	the smaller, as Python's does (26.1750)."""
	found: dict[str, Nest] = {}
	cycles = list(dict.fromkeys(
		tuple(recursion_cycle(structs, name)) for name in structs
		if is_recursive(structs, name)))
	for cycle in cycles:
		bounds = {(declared_depth(schema, one), depth_limit(schema, one))
		          for one in cycle}
		if len(bounds) != 1:
			continue
		declared, limit = bounds.pop()
		nest = Nest(declared, min(declared, limit),
		            f"_{cycle[0]}" if len(cycles) > 1 else "",
		            cycle)
		found.update({one: nest for one in cycle})
	return found


def _level(prefix: str, nest: Nest, body: str) -> str:
	"""`body`, a `validate`'s, one level down, and refused past the bound:
	how deep it is, counted from the first `validate` called."""
	down = f"{prefix}_down{nest.suffix}"
	return (f"(let {down} (inc (or {down} -1))\n"
	        f"\t(and (<= (or {down} 0) {nest.followed})\n\t\t{body} ) )")


def _opaque_as_bytes(resolved: ResolvedSchema) -> ResolvedSchema:
	"""Each `opaque` run as the run of bytes the other languages read it as
	(26.1835, 26.1851), so that nothing below asks for another kind."""
	if not any(placement.kind == "opaque"
	           for struct in resolved.structs.values()
	           for placement in struct.layout.placements):
		return resolved
	structs = {}
	for name, struct in resolved.structs.items():
		layout = replace(struct.layout, placements=[
			traverse.opaque_as_bytes(one) for one in struct.layout.placements])
		structs[name] = replace(struct, layout=layout, entries=[
			replace(one, placement=traverse.opaque_as_bytes(one.placement))
			for one in struct.entries])
	return replace(resolved, structs=structs)


def generate(schema: ast.Schema, resolved: ResolvedSchema, name: str,
		prefix: str = "situ") -> Emitted:
	"""The file. A struct that can hold itself is measured by functions that
	call each other, so each is taken to have its own until a pass shows one
	that does not, and the rest are written again without it.

	Written from the schema as its author declared it: a `[since]` member has
	here what the same member without one has, behind the version (26.1792)."""
	schema, resolved = described(schema, resolved)
	resolved = _opaque_as_bytes(resolved)
	nests  = _nests(schema, resolved.structs)
	_moved.clear()
	_structs.clear()
	_structs.update(resolved.structs)
	_followed[0] = bool(schema.follows())
	try:
		# Each round moves at least one more member, so this bounds the
		# schemas with more colliding members than it, as `mangle` does.
		for _ in range(16):
			made = _fixed(schema, resolved, name, prefix, nests)
			twice = _defined_twice(made.text)
			moving = {(struct, held) for struct, members in _members(schema, resolved)
			          for held in members
			          if f"{prefix}_{struct}_{held}" in twice
			          and (struct, held) not in _moved}
			if not moving:
				return made
			_moved.update(moving)
		return made
	finally:
		_moved.clear()
		_structs.clear()
		_followed[0] = False


def _fixed(schema: ast.Schema, resolved: ResolvedSchema, name: str,
		prefix: str, nests: Mapping[str, Nest]) -> Emitted:
	sized, asked = set(nests), set(nests)
	# What a run of bytes holds is asked of the run alone, so a struct held
	# before it is declared -- DTLS's hello holds the cipher suites after
	# it -- is taken on trust there, as long as it is written (26.1660).
	ahead = {held for struct in resolved.structs.values()
	         for placement in struct.layout.placements
	         if (held := holds_of(placement)) in resolved.structs}
	# So is what a tlv region's values are (26.1956).
	ahead |= {typed.struct for struct in resolved.structs.values()
	          for placement in struct.layout.placements
	          if placement.kind == "tlv"
	          for typed in tlv_typed_tags(schema, placement,
	                                     resolved.structs)
	          if typed.struct is not None}
	while True:
		made, extents, validated = _generate(schema, resolved, name, prefix,
		                                     nests, sized, asked, ahead)
		if sized <= extents and asked <= validated and ahead <= validated:
			return made
		sized, asked, ahead = (sized & extents, asked & validated,
		                       ahead & validated)


def _form_end(text: str, start: int) -> int:
	"""Where the form opening at `start` ends, just past its parenthesis:
	a transient symbol's text and a comment hold none that count."""
	depth, at = 0, start
	while at < len(text):
		here = text[at]
		if here == '"':
			at += 1
			while text[at] != '"':
				at += 2 if text[at] == "\\" else 1
		elif here == "#" and text[at - 1] in " \t\n(":
			at = text.index("\n", at)
			continue
		elif here == "(":
			depth += 1
		elif here == ")":
			depth -= 1
			if depth == 0:
				return at + 1
		at += 1
	raise ValueError(f"no end to the form at {start}")


#: A function of a message, as this file writes one.
_OF_A_MESSAGE = re.compile(r"(?m)^\(de \S+ (?=\(Msg[ )])")
#: A read of a message, or of the frame a cut made of it.
_NTH = re.compile(r"\(nth (Msg|Fr) \(inc ")
_LENGTH = re.compile(r"\(length (Msg|Fr)\)")


#: What a function of a message may call and still read only where it is
#: asked: each reads a byte, a number or a varint at an offset given it.
_LEAVES = re.compile(r"(?:let|nth|length|head|\S+_(?:byte|read_be|read_le|vi_\w+))")
_CALLED = re.compile(r"\(('?\S+) (?:Msg|M|Fr)\b")


def _held(text: str, prefix: str) -> str:
	"""Each function of a message that calls one more than a read run
	inside `<p>_in`, which holds the message for the call (26.1725); a
	function that only reads is held by its caller's. Its text is
	unchanged otherwise."""
	out: list[str] = []
	done = 0
	for found in _OF_A_MESSAGE.finditer(text):
		params = _form_end(text, found.end())
		close  = _form_end(text, found.start()) - 1
		if all(_LEAVES.fullmatch(called) for called
		       in _CALLED.findall(text, params, close)):
			continue
		out += [text[done:params], f" ({prefix}_in",
		        text[params:close].rstrip(), " ) )"]
		done = close + 1
	return "".join(out) + text[done:]


def _reached(text: str, prefix: str) -> str:
	"""Every `(nth Msg (inc AT))` as `(<p>_at Msg AT)`, and every `(length
	Msg)` as `(<p>_len Msg)`, and the same of a frame `Fr`: the same
	values, from what the call holds."""
	out: list[str] = []
	done = 0
	while found := _NTH.search(text, done):
		inc = found.start() + len(f"(nth {found[1]} ")
		end = _form_end(text, inc)
		if text[end] != ")":
			raise ValueError(f"`nth` of more than an offset at {found.start()}")
		out += [text[done:found.start()], f"({prefix}_at {found[1]} ",
		        _reached(text[inc + len("(inc "):end - 1], prefix), ")"]
		done = end + 1
	return _LENGTH.sub(lambda one: f"({prefix}_len {one[1]})",
	                   "".join(out) + text[done:])


def _defined_twice(text: str) -> set[str]:
	"""The names a file defines more than once."""
	seen: set[str] = set()
	twice: set[str] = set()
	for found in re.finditer(r"(?m)^\(de (\S+)", text):
		(twice if found[1] in seen else seen).add(found[1])
	return twice


def _members(schema: ast.Schema, resolved: ResolvedSchema
		) -> Iterator[tuple[str, set[str]]]:
	"""Each struct's members and named values by the names their functions
	take."""
	lets = {decl.name: {let.name for let in decl.lets}
	        for decl in schema.structs()}
	for struct in resolved.structs.values():
		yield struct.name, {c_name(local_name(struct, placement))
		                    for placement in struct.layout.placements} \
			| lets.get(struct.name, set())


class Names:
	"""What a struct's functions work out once and name: where a member
	starts behind the others (`C`), how long one is (`S`) and what one holds
	(`V`), each written from the names before it.

	Each was written out where it was used, and a place is a sum over the
	place before it and the length there, which starts from that place too:
	a record of twelve members of varying length was worked out by the power
	of two of them, 14 ms for flog's at 171 bytes.

	In a struct that can hold itself, how long a member is, is measured one
	level down, as its extent measures it and as Python's getters do: what
	stands behind a nesting past the bound was read where one level more put
	it. An element by its index and an arm are measured from no level, as
	Python measures them there."""

	_NAME = re.compile(r"\b[CSV]\d+\b")

	def __init__(self, prefix: str = "", nest: Nest | None = None) -> None:
		self.held: dict[str, str] = {}
		self.said: dict[str, str] = {}
		self.deep = "" if nest is None else f"{prefix}_deep{nest.suffix}"
		self.measures = None if nest is None else re.compile(
			rf"\b{re.escape(prefix)}_(?:"
			+ "|".join(map(re.escape, nest.cycle)) + r"):extent\b")

	def beneath(self, text: str) -> str:
		"""`text` one level down, where it measures one of the cycle."""
		if self.measures is None or not self.measures.search(text):
			return text
		return f"(let {self.deep} (inc (or {self.deep} 0)) {text})"

	def name(self, kind: str, text: str, said: str = "") -> str:
		"""`text` under a name, or itself where it is as short as one."""
		if text.isdigit() or self._NAME.fullmatch(text):
			return text
		new = f"{kind}{len(self.held) + 1}"
		self.held[new] = text
		self.said[new] = said
		return new

	def bound(self, body: str, beneath: bool = False) -> str:
		"""`body` with the names it uses bound ahead of it, in order, and
		spelled `C_4` there: one bound inside a check on how deep a struct
		nests was bound again around it, where the nesting never ended.
		`beneath`: its lengths are measured one level down."""
		used: set[str] = set()
		more = set(self._NAME.findall(body))
		while more:
			used |= more
			more = {name for one in more
			        for name in self._NAME.findall(self.held[one])} - used
		lines = [f"{name} "
		         + (self.beneath(text) if beneath and name[0] == "S" else text)
		         for name, text in self.held.items()
		         if name in used]
		# The message's length is a walk of it, and every place asks.
		if sum(one.count("(length Msg)") for one in (body, *lines)) > 1:
			lines = ["Ln (length Msg)",
			         *(one.replace("(length Msg)", "Ln") for one in lines)]
			body = body.replace("(length Msg)", "Ln")
		return body if not lines else self._NAME.sub(
			lambda m: f"{m[0][0]}_{m[0][1:]}",
			"(let (" + "\n\t\t\t".join(lines) + " )\n\t\t" + body + " )")

	def bind(self, text: str) -> str:
		"""A struct's functions, each binding what it uses; and in a comment
		a place is said in words."""
		out: list[str] = []
		for part in re.split(r"(?m)^(?=\(de |#)", text):
			if part.startswith("#"):
				head, sep, rest = part.partition("\n")
				out.append(self._NAME.sub(
					lambda m: self.said.get(m[0]) or m[0], head) + sep + rest)
				continue
			whole = re.fullmatch(
				r"(\(de \S+ \([^)]*\)\n\t\(default At 0\)\n\t)(.*) \)(\s*)",
				part, re.S)
			if whole is None:
				out.append(part)
				continue
			body = self.beneath(whole[2]) \
				if ":span (" in whole[1] else whole[2]
			if self._NAME.search(body):
				body = self.bound(body, beneath=True)
			out.append(f"{whole[1]}{body} ){whole[3]}")
		return "".join(out)


@dataclass(frozen=True)
class Aged:
	"""A `[since]` member that is not one scalar, while what a member of its
	shape has is being written: the version's test, and where each list and
	place stood before it."""

	test: str
	name: str
	written: int
	checked: int
	cursor: str
	need: str | None


def _aged(late: Aged, out: list[str], checks: list[str], names: Names,
		cursor: str | None, need: str | None,
		sizes: dict[str, str]) -> tuple[str | None, str | None]:
	"""What was written for it, there only from its version on: each function
	NIL in an older message, no byte of it measured and nothing asked of it
	(26.1792). Where the next member starts, and what is declared so far."""
	def behind(found: "re.Match[str]") -> str:
		return f"{found[1]}(and {late.test}\n\t\t{found[2]} ) ){found[3]}"
	for index in range(late.written, len(out)):
		out[index] = "".join(
			part if part.startswith("#") else re.sub(
				r"(?s)\A(\(de \S+ \([^)]*\)\n\t\(default At 0\)\n\t)(.*) \)(\s*)\Z",
				behind, part)
			for part in re.split(r"(?m)^(?=\(de |#)", out[index]))
	if checks[late.checked:]:
		asked = "\n\t\t\t".join(one.strip() for one in checks[late.checked:])
		checks[late.checked:] = [f"\t\t(or (not {late.test})\n"
		                         f"\t\t\t(and {asked}) )"]
	if late.name in sizes:
		sizes[late.name] = names.name(
			"S", f"(if {late.test} {sizes[late.name]} 0)")
	if cursor is not None:
		cursor = names.name("C", f"(if {late.test} {cursor} {late.cursor})",
		                    f"the end of {late.name}")
	if need is not None:
		need = None if late.need is None \
			else f"(if {late.test} {need} {late.need})"
	return cursor, need


def _generate(schema: ast.Schema, resolved: ResolvedSchema, name: str,
		prefix: str, nests: Mapping[str, Nest], sized: set[str],
		asked: set[str], ahead: set[str]) -> tuple[Emitted, set[str], set[str]]:
	env  = resolved.layout.env
	constants = dict(env.named_constants)
	constants.update(_enum_constants(schema, env))
	varints = {decl.name: decl for decl in schema.varints()}
	codecs: dict[str, object] = {decl.name: decl for decl in schema.codecs()}
	families: set[str] = set()
	# The structs given a `validate`, and what reads each struct's members.
	validated: set[str] = set(asked)
	# Those whose validate asks how much of the frame is left, `[fills_frame]`
	# among them: asked only where the message ends with the frame, at the top
	# and where a `[holds]` run or a sized variant is cut to its own.
	framed: set[str] = set()
	# And which of them were written: `sized` and `asked` are taken on trust.
	has_extent: set[str] = set()
	has_validate: set[str] = set()
	reads: dict[str, dict[str, str]] = {}
	enums = {decl.name for decl in schema.decls if isinstance(decl, ast.EnumDecl)}
	tokens = {decl.name: decl for decl in schema.token_sets()}
	closed = _closed_enums(schema, env)
	ruled = _ruled(schema, set(resolved.structs))
	out_enums = _enums(prefix, schema, env)
	extents: set[str] = set(sized)
	structs_by_name = resolved.structs
	struct_attrs = {decl.name: decl.attrs for decl in schema.decls
	                if isinstance(decl, ast.StructDecl)}
	variants: list[tuple[ResolvedStruct, Placement]] = []
	out  = [f"# Generated by situc {__version__} from {name}.situ: PicoLisp"
	        " accessors.",
	        "# What this backend does not reach yet is declined below, by name"
	        " (26.1505).", "# Do not edit.", "",
	        RUNTIME.format(p=prefix), *out_enums, ""]
	for struct in resolved.structs.values():
		layout = struct.layout
		begun = len(out)
		taken: list[str] = []
		free: dict[str, str] = {}
		out.append(f"# -- struct {struct.name}")
		if layout.is_fixed_size and layout.size_bytes is not None:
			out.append(f"(de {prefix}_{struct.name}_size () {layout.size_bytes})")
			out.append(f"(de {prefix}_{struct.name}_fits (Msg At)\n"
			           f"\t(default At 0)\n"
			           f"\t(>= (- (length Msg) At) {layout.size_bytes}) )")
		checks: list[str] = []
		# Only where every member is one this slice reads, none of them an
		# enum (a closed one is a check) and no `when` names the struct: a
		# member it cannot read may carry a check it would then skip.
		# And no attribute on the struct itself: `[fills_frame]` refuses a
		# byte after it (edges' `exact_frame`), and the next one may ask
		# something else this does not.
		# A struct's `[depth]` is asked below, and `[allow_straddle]` lets
		# its bits lie as they do, which no message can break.
		# Why not, in order, for the line that says so where it would be.
		missing: list[str] = []
		unasked = sorted(
			{attr.name for attr in struct_attrs.get(struct.name, ())}
			- {"allow_straddle", "fills_frame"}
			# `[endian]` decides how a member reads, which its getter does,
			# from a marker too (26.1609): nothing for `validate` to ask.
			# `[version]` names the member each `[since]` one is held to.
			# `[encoding]` and `[bit_order]` are what its members say.
			- {"endian", "version", "encoding", "bit_order"}
			- ({"depth", "limit"} if struct.name in nests
			   or known_bound(schema, structs_by_name, struct.name)
			   is not None else set()))
		complete = not unasked or _without(
			missing, f"the struct's [{', '.join(unasked)}]")
		# What its functions work out once, by name.
		names = Names(prefix, nests.get(struct.name))
		# How each member is read from outside, which no name here is in.
		calls: dict[str, str] = {}
		# Where the next member starts, relative to the struct: a number,
		# or an expression once a length the data chose comes first, or
		# None once something this slice cannot measure does.
		cursor: str | None = "0"
		# And what the struct DECLARES it occupies, unclamped: a run's
		# length as its field says it, past the frame or not. An arm is
		# refused where this overruns the frame, as every backend's is.
		need: str | None = "0"
		# How many bits of the byte at `cursor` the members before took.
		pending = 0
		# Once a member skips what is ahead of it, a place is the cursor
		# rather than the layout's, which counts the members alone; and
		# where the cursor is lost too, none is known here.
		led   = False
		loose = False
		# Where each element of a run of structs starts, by the run's name.
		places: dict[str, str] = {}
		# How many bytes each member whose length the data chose takes.
		sizes: dict[str, str] = {}
		# The nested structs and runs of them whose place is known here.
		placed: list[str] = []
		# What reads each member a size may name, as a number.
		read: dict[str, str] = {}
		# What the struct declares short of a trailing pad, which the
		# frame need not hold: every reader checks the pad bytes there
		# are and asks no more (26.1637).
		before_pad: str | None = None
		late: Aged | None = None
		for placement in layout.placements:
			if late is not None:
				cursor, need = _aged(late, out, checks, names, cursor, need, sizes)
				late = None
			# A run's element is placed in a frame of its own -- `recs[]`
			# at 0 -- so it is no member of this struct's sequence, and an
			# offset relative to a frame is not this struct's (26.1505).
			direct = placement.path == f"{struct.name}.{placement.name}" \
				and "[" not in placement.path and not placement.frame_relative
			# Read with its own struct's getters, where that struct was placed.
			if any(placement.path.startswith((f"{one}.", f"{one}["))
			       for one in placed):
				continue
			at: str | None = None
			bit = 0
			if loose:
				pass
			elif direct and not led and placement.offset_bits is not None \
					and not placement.frame_base_dynamic:
				at = str(placement.offset_bits // BITS_PER_BYTE)
				bit = placement.offset_bits % BITS_PER_BYTE
			else:
				at, bit = (cursor, pending) if direct else (None, 0)
			# What is skipped ahead of a member moves it and all behind it, and
			# the layout counts the members alone: a JSON key with a space
			# before its quote was read a byte early.
			# Where the cursor is known, the lead is counted there and the
			# member read past it as one with none, as Python's `_lead` has
			# it: JSON's value and an s-expression peek their kind behind
			# whitespace (26.1643).
			this_led = False
			if direct and placement.skip and at is not None and not bit:
				base = at if at.isdigit() else need
				lead = names.name(
					"S", f"({prefix}_lead Msg (+ At {at})"
					     f" '({' '.join(map(str, placement.skip))}))",
					f"the lead of {placement.name}")
				at   = names.name("C", f"(+ {at} {lead})",
				                  f"where {placement.name} starts")
				need = None if base is None else f"(+ {base} {lead})"
				placement = replace(placement, skip=())
				led  = True
				this_led = True
			elif direct and placement.skip:
				loose = True
				at    = None
			if direct:
				need_at = at if at is not None and at.isdigit() else need
				before_pad = None
			# What is no one scalar is written as if every message had it, and
			# `_aged` puts the version before all of that when it is done.
			if direct and placement.kind == "field" \
					and placement.since is not None and not _one_scalar(placement):
				if cursor is None or pending or bit \
						or placement.version_field not in read:
					out.append(f"# No getter for {placement.path}: its version or"
					           " its place is one this slice cannot follow.")
					complete = _without(missing, f"{placement.path}, which it cannot read")
					cursor, need, pending = None, None, 0
					continue
				late = Aged(f"(>= {read[placement.version_field or '']}"
				            f" {placement.since})", placement.name, len(out),
				            len(checks), cursor, need)
				placement = replace(placement, since=None, attrs=tuple(
					attr for attr in placement.attrs if attr.name != "since"))
			# A member a token set types is a run of bytes, read as one, and
			# one of the set's spellings where it says `default = error`.
			spelled = (_spelled(prefix, tokens[placement.type_name or ""],
			                    env.token_sets[placement.type_name or ""])
			           if direct and placement.type_name in tokens else None)
			if spelled is not None:
				placement = replace(placement, type_name="u8")
			scanned = (_scanned(prefix, struct, placement, at)
			           if direct and at is not None and not bit else None)
			# Digits this does not read still end where they end, so the
			# struct is measured and has no `validate` (26.1643).
			digits  = scanned is None and direct and at is not None \
				and not bit and placement.radix is not None
			if digits:
				assert at is not None
				scanned = _scanned(prefix, struct, placement, at, digits=True)
			ends = f"the end of {placement.name}"
			if scanned is not None:
				text, scan = scanned
				out.append(text)
				scan = names.name("V", scan)
				span = names.name("S", f"(+ (car {scan}) (cdr {scan}))"
				                  if placement.delimiter_consumed
				                  else f"(car {scan})")
				sizes[placement.name] = span
				cursor = names.name("C", f"(+ {at} {span})", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				# Ended by its delimiter rather than by the frame or its cap,
				# where the delimiter is its own (`must_be_terminated`).
				if must_be_terminated(placement):
					checks.append(f"\t\t(gt0 (cdr {scan}))")
				if digits and not _scaled(placement) \
						and _unread_digits(placement) is not None:
					complete = _without(missing, f"{placement.path}, a number written in digits")
					continue
				if digits and not placement.scaled:
					# Spelled as the schema says, parsed, and within what it
					# states, as Python's `validate` asks them (26.1647); and
					# read by what it sizes as its `_value`, 0 where the
					# digits do not parse.
					assert at is not None
					digit_bytes = names.name(
						"V", _digits(prefix, placement, f"(car {scan})", at),
						f"the digits of {placement.name}")
					digit_call = names.name(
						"V", _parse_digits(prefix, placement, digit_bytes),
						placement.name)
					digit_local = _member(prefix, struct.name, placement.name)
					read[placement.name]  = f"(or {digit_call} 0)"
					calls[placement.name] = f"(or ({digit_local} Msg At) 0)"
					free[placement.name]  = calls[placement.name]
					digit_spelled = _spelling(prefix, placement, digit_bytes)
					if digit_spelled is not None:
						checks.append(f"\t\t{digit_spelled}")
					checks.append(f"\t\t{digit_call}")
					digit_bounds = _text_bounds(struct, placement, digit_call, env)
					if digit_bounds is None:
						complete = _without(missing, f"{placement.path}, whose constraints it cannot state")
					checks += digit_bounds or []
					continue
				if digits:
					# Spelled as Python's `digits_minimal` asks, and parsed:
					# reading it is the check (26.1645).
					assert at is not None
					held = names.name("V", _digits(prefix, placement,
					                               f"(car {scan})", at),
					                  f"the digits of {placement.name}")
					if spelling_check(placement):
						checks.append(f"\t\t({prefix}_spelled {held} 10 3)")
					checks.append(f"\t\t({prefix}_scaled {held}"
					              f" {placement.radix_min} {placement.radix_max})")
					continue
				asks = _run_checks(prefix, struct, placement, at or "0",
				                   f"(car {scan})", structs_by_name,
				                   validated | framed | ahead,
				                   _digits(prefix, placement, f"(car {scan})",
				                           at or "0")
				                   if placement.trimmed else None)
				if spelled:
					checks.append(spelled % f"(head (car {scan}) (nth Msg (inc (+ At {at}))))")
				if asks is None or placement.arguments:
					complete = _without(missing, f"{placement.path}, a run whose elements it cannot check")
				checks += asks or []
				continue
			# A struct or an arm behind a length stands in the frame or at its
			# end, as every reader's `advance` has it: one of no bytes is
			# there even where the members before it overran.
			if direct and at is not None and not at.isdigit() \
					and not names.held.get(at, at).startswith("(min ") \
					and (placement.kind == "variant"
					     or placement.type_name in structs_by_name):
				at = names.name("C", f"(min {at} (- (length Msg) At))",
				                names.said.get(at, ""))
			# A coded or sealed region is its window and nothing in it, as
			# Python's `validate` asks it: the interior is the codec's to
			# give, so its members are no checks here (26.1691).
			window = (_region(prefix, struct, placement, read, at, codecs,
			                  structs_by_name, constants)
			          if direct and at is not None and not bit
			          and placement.kind in ("coded", "sealed") else None)
			if window is not None:
				text, occupies, asks = window
				placed.append(placement.path)
				out.append(text)
				occupies = names.name("S", occupies)
				sizes[placement.name] = occupies
				checks += [ask.replace("%s", occupies) for ask in asks]
				cursor = names.name(
					"C", f"(min (+ {at} {occupies}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {occupies})"
				continue
			nested = structs_by_name.get(placement.type_name or "") \
				if direct and at is not None and not bit \
				and placement.kind == "field" \
				and placement.array_count is None \
				and placement.sized_by is None \
				and placement.located is None and placement.scalar is None \
				and placement.repeat_while is None and not placement.delimiters \
				and placement.size_expr is None and placement.codec is None \
				else None
			given = _handed(prefix, struct, placement, nested, read, constants) \
				if nested is not None else None
			if nested is not None and given is not None \
					and (nested.layout.is_fixed_size
					     or nested.name in extents):
				local = f"{_member(prefix, struct.name, placement.name)}"
				placed.append(placement.path)
				occupies = (str(nested.layout.size_bytes)
				            if nested.layout.is_fixed_size
				            else f"({prefix}_{nested.name}:extent Msg"
				                 f" (+ At {at}){given})")
				# Where the frame holds the struct, its offset, as Python's
				# nested view is made; NIL where it does not, nor where it
				# is short of the struct's minimum (26.1466): a varint that
				# cannot be read measures nothing.
				least = size_floor(structs_by_name, nested.name)
				occupies = names.name("S", occupies)
				sizes[placement.name] = occupies
				fits  = f"(>= (- (length Msg) At {at}) {occupies})"
				if not occupies.isdigit():
					fits += f" (>= {occupies} {least})"
				out.append(f"# {placement.path}: a {nested.name} at {at}\n"
				           f"(de {local} (Msg At)\n"
				           f"\t(default At 0)\n"
				           f"\t(and {fits}"
				           f" (+ At {at})) )")
				cursor = names.name(
					"C", f"(min (+ {at} {occupies}) (- (length Msg) At))", ends)
				need = (None if need_at is None
				        else f"(+ {need_at} {occupies})")
				# What it holds, under its own name for a size to read.
				for member, call in reads.get(nested.name, {}).items():
					inside = f"(let At (+ At {at}) {call})"
					# One read over the struct's own view is zero where
					# the frame is short of its least, as the others have
					# it: 1 for an index cut at the fifth byte (26.2002).
					named = traverse.by_local_name(struct).get(
						f"{placement.name}.{member}")
					if named is not None and not nested.layout.is_fixed_size \
							and traverse.read_through_its_struct(
								struct, named) is not None:
						inside = (f"(if (>= (- (length Msg) At {at})"
						          f" {nested.layout.size_bytes}) {inside} 0)")
					read[f"{placement.name}.{member}"] = names.name("V", inside)
					calls[f"{placement.name}.{member}"] = names.bound(inside)
				if nested.name in validated and not placement.attrs:
					checks += [f"\t\t{fits}",
					           f"\t\t({prefix}_{nested.name}_validate Msg"
					           f" (+ At {at}){given})"]
				else:
					complete = _without(missing, f"{placement.path}, a struct with no validate here")
				continue
			counted = (_struct_run(prefix, struct, placement, read, at, names,
			                       structs_by_name, extents, constants, places,
			                       reads)
			           if direct and at is not None and not bit else None)
			if counted is None and direct and at is not None and not bit \
					and placement.kind == "field":
				counted = _while_run(prefix, struct, placement, at, names,
				                     structs_by_name, extents, reads, constants,
				                     places, read)
			if counted is not None:
				text, span, each = counted
				out.append(text)
				placed.append(placement.path)
				span = names.name("S", span)
				sizes[placement.name] = span
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				element = structs_by_name.get(placement.type_name or "")
				handed = (_handed(prefix, struct, placement, element, read, constants)
				          if placement.arguments and element is not None
				          else "")
				if placement.type_name in validated and handed is not None:
					# An element taking arguments is validated with what the
					# run hands it, as every backend does (0068): a holder's
					# start is one (26.1601).
					element_check = (
						f"((M A) ({prefix}_{placement.type_name}_validate"
						f" M A{handed}))" if handed else
						f"{prefix}_{placement.type_name}_validate")
					checks.append("\t\t" + each % element_check)
				else:
					complete = _without(missing, f"{placement.path}, a run of structs with no validate here")
				continue
			# A run of bytes an integer enum types: its bytes, and each one of
			# the enum's members where it is closed, as Python asks a run of
			# an `error` enum (26.1013, 26.1658).
			elements = closed.get(placement.type_name or "") \
				if direct and placement.type_name in enums \
				and placement.scalar is not None \
				and placement.scalar.bits == BITS_PER_BYTE \
				and placement.element_bits == BITS_PER_BYTE \
				and placement.kind == "field" and not placement.delimiters \
				and (placement.array_count is not None
				     or placement.sized_by is not None
				     or placement.size_expr is not None) \
				and placement.type_name not in env.byte_enums else None
			if elements is not None and placement.scalar is not None:
				placement = replace(placement,
				                    type_name=placement.scalar.name)
			# `body[used] [size = 16]` occupies its pin whatever `used` says,
			# hands out `used` bytes of it at most, and is held to it, as
			# Python's `validate` holds it (26.1661). Bytes only.
			pin = (placement.pinned_bits // BITS_PER_BYTE
			       if direct and placement.pinned_bits is not None
			       and placement.pinned_bits % BITS_PER_BYTE == 0
			       and placement.element_bits == BITS_PER_BYTE
			       and placement.array_count is None
			       and placement.sized_by != "remaining" else None)
			if pin is not None:
				# What the pin says is said here, and of it nothing else.
				placement = replace(placement, pinned_bits=None, attrs=tuple(
					attr for attr in placement.attrs if attr.name != "size"))
			length = (_run_length(prefix, struct, placement, read, at,
			                      constants)
			          if direct and at is not None and not bit else None)
			unpinned = length if pin is not None else None
			if unpinned is not None:
				length = f"(min {pin} {unpinned})"
			if length is not None and at is not None:
				local = f"{_member(prefix, struct.name, placement.name)}"
				text, span, whole = _run(prefix, struct, placement, length, at,
				                         late is not None)
				out.append(text)
				if unpinned is not None:
					span = str(pin)
					checks.append(f"\t\t(<= {unpinned} {pin})")
				span = names.name("S", span)
				sizes[placement.name] = span
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				# A run asks nothing of `validate` but to fit the frame,
				# which the extent below asks, and what its attributes say
				# of its bytes.
				asks = _run_checks(prefix, struct, placement, at, span,
				                   structs_by_name, validated | framed | ahead)
				if spelled:
					checks.append(spelled % f"(head {span} (nth Msg (inc (+ At {at}))))")
				if elements:
					# The bytes as they are, where the enum's may be signed.
					bytes_of = " ".join(str(one & 0xFF) for one in elements)
					checks.append(f"\t\t(fully '((B) (member B '({bytes_of})))"
					              f" (head {span} (nth Msg (inc (+ At {at})))))")
				if asks is None or not whole:
					complete = _without(missing, f"{placement.path}, a run it cannot check whole")
				checks += asks or []
				# `[remaining] max 4`: held to its cap, as `validate` holds it --
				# in bytes, which a cap of `u16`s is twice (26.1469).
				if placement.remaining_cap is not None:
					capped = cap_bytes({}, placement) if placement.element_bits != 8 \
						else placement.remaining_cap
					# `max 0` is a run of no bytes, as the solver sizes it and
					# its getter hands it out, and the bytes left are held to
					# none all the same, as Python's `validate` holds them
					# (26.1692): bbq-predictor's `trailing`.
					held = (f"(max 0 (- (length Msg) At {at}))"
					        if placement.array_count is not None else span)
					checks.append(f"\t\t(<= {held} {capped})")
				# And whole elements: a `u16` run over three bytes is one
				# element and a byte nobody read, which Python refuses (26.736).
				stride = remaining_stride(structs_by_name, placement)
				if stride is not None:
					checks.append(f"\t\t(=0 (% {span} {stride}))")
				continue
			# A tlv region to the frame's end, walked whole (26.1672).
			region = (_tlv(prefix, struct, placement, at, varints, constants,
			               structs_by_name, validated | framed | ahead,
			               families, schema)
			          if direct and at is not None and not bit
			          and placement.kind == "tlv"
			          and (placement is layout.placements[-1]
			               or placement.tlv_grammar is not None
			               and placement.tlv_grammar.end is not None)
			          else None)
			if region is not None:
				out.append(region)
				span = names.name("S", f"(max 0 (- (length Msg) At {at}))"
				                  if placement is layout.placements[-1] else
				                  f"({_member(prefix, struct.name, placement.name)}"
				                  ":len Msg At)")
				sizes[placement.name] = span
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				checks.append(f"\t\t({_member(prefix, struct.name, placement.name)}"
				              ":whole Msg At)")
				continue
			if direct and placement.kind == "tlv":
				out.append(f"# No getter for {placement.path}: " + (
					"a marker states its byte order"
					if placement.marker is not None
					else "a member follows it"
					if placement is not layout.placements[-1]
					else "a part, a length or a `type` it does not ask") + ".")
				complete = _without(missing, f"{placement.path}, a tlv region it does not walk")
				cursor, need, pending = None, None, 0
				continue
			declared = varints.get(placement.varint or "") \
				if direct and at is not None else None
			walked = (_varint_run(prefix, struct, placement, at, declared,
			                      read, constants)
			          if declared is not None and at is not None and not bit
			          and placement.scalar is None else None)
			if walked is not None:
				run_text, run_family, run_checks = walked
				families.add(run_family)
				out.append(run_text)
				span = names.name(
					"S", f"({_member(prefix, struct.name, placement.name)}:len"
					     " Msg At)")
				sizes[placement.name] = span
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				checks += [f"\t\t{one}" for one in run_checks]
				continue
			number = (_varint(prefix, struct, placement, at, declared)
			          if declared is not None and at is not None
			          and (not bit or declared.shared_bits) else None)
			if number is not None:
				text, used, scan, made = number
				families.add(used)
				out.append(text)
				local = f"{_member(prefix, struct.name, placement.name)}"
				scan  = names.name("V", scan)
				call  = names.name("V", made % scan, placement.name)
				read[placement.name]  = f"(or {call} 0)"
				calls[placement.name] = f"(or ({local} Msg At) 0)"
				span   = names.name("S", f"(or (cdr {scan}) 0)")
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				pending = 0
				# Read at all, and in its one spelling where it has one.
				checks.append(f"\t\t{call}")
				held_to = _constraints(struct, placement, env)
				if held_to is None or {attr.name for attr in placement.attrs} \
						- set(CHECKED):
					complete = _without(missing, f"{placement.path}, which states what it does not check")
				for kind, value in held_to or []:
					test = {"must_eq": "=", "min": ">=", "max": "<="}[kind]
					checks.append(f"\t\t({test} {call} {value})")
				continue
			# One chosen by how many bytes are left, a frame's end deciding it.
			if placement.kind == "variant" \
					and placement.discriminant == "remaining" \
					and at is not None:
				read["remaining"] = names.name(
					"V", f"(max 0 (- (length Msg) At {at}))", "what is left")
			# By arithmetic over fields it has read (26.1882).
			elif placement.kind == "variant" and at is not None \
					and placement.discriminant \
					and placement.discriminant not in read:
				picked = _switched(prefix, struct, placement.discriminant,
				                   read, at, constants)
				if picked is not None:
					read[placement.discriminant] = names.name(
						"V", picked, "what it switches on")
			chosen = (_variant(prefix, struct, placement, at,
			                   read[placement.discriminant or ""],
			                   structs_by_name, extents, validated, enums,
			                   read, constants, names, framed, env, closed,
			                   schema)
			          if direct and at is not None and not bit
			          and placement.kind == "variant"
			          and placement.discriminant in read else None)
			if chosen is not None:
				out.append(chosen.text)
				placed.append(placement.path)
				span = names.name("S", chosen.span)
				sizes[placement.name] = span
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				if chosen.check is None:
					complete = _without(missing, f"{placement.path}, a variant whose arms it cannot check")
				else:
					checks.append(f"\t\t{chosen.check}")
				continue
			# A pad reads nothing: its length is the bytes from its own
			# place in the struct to the next multiple of n, unclamped, as
			# every reader measures it (0043, 26.1637). RIFF's chunk ends in
			# `pad_to(2)`, and no chunk had an extent here.
			if direct and placement.pad_to is not None and at is not None \
					and not bit and need_at is not None:
				n = placement.pad_to
				# Held to the frame, as Python's measure is: a pad the frame
				# ends inside is the bytes there are (26.1640).
				span = names.name("S", f"(max 0 (- (min (+ {need_at}"
				                  f" (% (- {n} (% {need_at} {n})) {n}))"
				                  f" (- (length Msg) At)) {need_at}))")
				sizes[placement.name] = span
				out.append(f"# {placement.path}: padding to a multiple of {n}.")
				# Reserved, so `[must_be_zero]` unless it says otherwise,
				# as Python and C hold a pad's bytes.
				policy = reserved_constraint(placement.attrs)
				if policy is not None:
					want = "=0" if policy == "must_be_zero" else "'((B) (= B 255))"
					checks.append(f"\t\t(fully {want} (head {span}"
					              f" (nth Msg (inc (+ At {at})))))")
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = f"(+ {need_at} {span})"
				before_pad = need_at
				continue
			# Bits or bytes nothing names: no getter, and what its policy
			# says of them is a check. Not of those a later version
			# added: Python asks it of every version and the walker does
			# not, so nothing says which is right here.
			if direct and placement.kind == "reserved" and at is not None \
					and (placement.since is None or (
						placement.version_field in read and not bit
						and not placement.size_bits % BITS_PER_BYTE)) \
					and placement.size_max_bits == placement.size_bits \
					and placement.size_bits and placement.pad_to is None \
					and placement.pad_bounds is None:
				check = _reserved(prefix, placement, at, bit) \
					if placement.since is None else None
				if check is None:
					complete = _without(missing, f"{placement.path}, reserved bits it cannot check")
				elif check:
					checks.append(f"\t\t{check}")
				out.append(f"# {placement.path}: {placement.size_bits} bits at"
				           f" {at}, reserved.")
				if placement.since is not None:
					span = names.name(
						"S", f"(if (>= {read[placement.version_field or '']}"
						f" {placement.since})"
						f" {placement.size_bits // BITS_PER_BYTE} 0)")
					cursor = names.name(
						"C", f"(min (+ {cursor} {span}) (- (length Msg) At))",
						ends) if cursor is not None else None
					need = None if need is None else f"(+ {need} {span})"
					continue
				cursor, pending = _past(at, bit, placement.size_bits)
				cursor = names.name("C", cursor or "0", ends)
				need, _ = _past(need_at, bit, placement.size_bits)
				continue
			# Reserved bytes the message counts, ustar's and cpio's padding to
			# a block: measured as any run, and held to their policy.
			filler = (_run_length(prefix, struct, replace(
				placement, kind="field", attrs=()), read, at, constants)
			          if direct and placement.kind == "reserved"
			          and at is not None and not bit
			          and placement.since is None
			          and placement.pinned_runs is None
			          and placement.pad_to is None
			          and placement.pad_bounds is None
			          and placement.element_bits == BITS_PER_BYTE else None)
			if filler is not None:
				span = names.name("S", f"(max 0 {filler})")
				sizes[placement.name] = span
				out.append(f"# {placement.path}: bytes at {at}, reserved.")
				policy = reserved_constraint(placement.attrs)
				if policy is not None:
					want = "=0" if policy == "must_be_zero" else "'((B) (= B 255))"
					checks.append(f"\t\t(fully {want} (head {span}"
					              f" (nth Msg (inc (+ At {at})))))")
				cursor = names.name(
					"C", f"(min (+ {at} {span}) (- (length Msg) At))", ends)
				need = None if need_at is None else f"(+ {need_at} {span})"
				continue
			# An `authenticated` region holds no bytes of its own: its
			# members sit where they would without it, so the cursor
			# passes it unmoved (edges' `covered_tail` read `head` four
			# bytes late until it did).
			# A `parameter` is in no frame and occupies nothing: the member
			# after it starts where it did.
			if direct and placement.parameter:
				# Held by the caller, as `Arg_` and its name, which no local
				# here is called.
				whole_number = placement.scalar is not None \
					and placement.scalar.kind in (ScalarKind.UINT, ScalarKind.SINT) \
					and not placement.scalar.is_bcd \
					and not placement.scalar.frac_bits
				taken.append(f"Arg_{placement.name}")
				if whole_number and placement.type_name not in enums:
					read[placement.name] = taken[-1]
				out.append(f"# {placement.path} is the argument {taken[-1]}"
				           " and takes no bytes.")
				# Its bounds are the caller's to keep: Python's `validate` asks
				# nothing of an argument's `[min]` or `[max]` (26.1663).
				if not whole_number or placement.type_name in enums \
						or {attr.name for attr in placement.attrs} \
						- {"stream", "min", "max"}:
					complete = _without(missing, f"{placement.path}, an argument it does not check")
				continue
			# A member `at` an offset stands elsewhere in the message, and a
			# `peek` is read where the next one is, so the one after either
			# starts where it did (edges' `located_tail` read `tail` two
			# bytes late until it did).
			# With the struct's arguments as `Arg_`, which `calls` has not:
			# a holder's start is one (26.1601).
			with_arguments = {**calls, **{
				name: one for name, one in read.items()
				if one.startswith("Arg_")}}
			elsewhere = (_placed(prefix, struct, placement, structs_by_name,
			                     extents, validated, with_arguments, constants)
			             if direct and placement.located is not None else None)
			if elsewhere is not None:
				text, there = elsewhere
				out.append(text)
				placed.append(placement.path)
				if there is None:
					complete = _without(missing, f"{placement.path}, a struct with no validate here")
				elif there:
					checks.append(f"\t\t{there}")
				continue
			if direct and (placement.located is not None or placement.peek
			               and placement.from_end is not None):
				out.append(f"# No getter for {placement.path}: "
				           + ("it is peeked at the frame's end."
				              if placement.peek else
				              "the data says where it stands."))
				complete = _without(missing, f"{placement.path}, which the data places")
				continue
			if direct and placement.kind == "authenticated":
				out.append(f"# {placement.path}: a tag's coverage, no bytes"
				           " of its own.")
				if placement.attrs:
					complete = _without(missing, f"{placement.path}, a tag with attributes")
				continue
			# A checksum or a signature, as its bytes: all of them or none. In
			# every language whether it is right is asked of the bytes it
			# covers, by a call of its own, and `validate` asks that it is
			# there, which the extent does. A sealed region's tag too, which
			# only opening the region checks (26.1691).
			if direct and placement.kind in ("checksum", "tag") and at is not None \
					and not bit and placement.size_bits \
					and placement.size_bits % BITS_PER_BYTE == 0 \
					and placement.size_max_bits == placement.size_bits \
					and placement.located is None and placement.since is None:
				size = placement.size_bits // BITS_PER_BYTE
				local = f"{_member(prefix, struct.name, placement.name)}"
				out.append(f"# {placement.path}: {size} bytes at {at}, which"
				           " nothing here computes\n"
				           f"(de {local}:len (Msg At)\n\t(default At 0)\n"
				           f"\t{size} )\n"
				           f"(de {local} (Msg At)\n\t(default At 0)\n"
				           f"\t(and (>= (- (length Msg) At {at}) {size})"
				           f" (head {size} (nth Msg (inc (+ At {at}))))) )")
				cursor, pending = _past(at, 0, placement.size_bits)
				cursor = names.name("C", cursor or "0", ends)
				need, _ = _past(need_at, 0, placement.size_bits)
				if {attr.name for attr in placement.attrs} - {"self_as"}:
					complete = _without(missing, f"{placement.path}, a checksum it does not compute")
				continue
			# And one of a few bits, USB's `u5 crc`: the number they are.
			if direct and placement.kind == "checksum" and at is not None \
					and placement.scalar is not None \
					and placement.scalar.kind is ScalarKind.UINT \
					and _in_bits(placement) and placement.bit_order is not None \
					and placement.size_bits == placement.scalar.bits \
					and placement.size_max_bits == placement.size_bits \
					and placement.array_count is None \
					and placement.located is None and placement.since is None:
				text, load = _bit_getter(prefix, struct, placement, at, bit)
				out.append(text)
				cursor, pending = _past(at, bit, placement.size_bits)
				cursor = names.name("C", cursor or "0", ends)
				need, _ = _past(need_at, bit, placement.size_bits)
				if {attr.name for attr in placement.attrs} - {"self_as"}:
					complete = _without(missing, f"{placement.path}, a checksum it does not compute")
				continue
			# Digits in a width the schema or the message states: cpio's
			# `hex u32 ino[8]`, ustar's `[padded]` octal, as many as a field
			# says or the frame leaves. The number, NIL where Python's
			# property raises; and in `validate` its spelling, that it
			# parses and what it states, as Python's asks (26.1647).
			digit_width = (_text_width(prefix, struct, placement, read, at,
			                           constants)
			               if direct and at is not None and not bit
			               and placement.kind == "field"
			               and placement.radix is not None
			               and not placement.delimiters
			               and _unread_digits(placement) is None
			               and not (placement.peek or placement.skip
			                        or placement.trimmed or placement.codec
			                        or placement.located is not None
			                        or placement.since is not None
			                        or placement.register is not None
			                        or placement.from_end is not None
			                        or placement.shares_byte
			                        or getattr(placement.on_read, "value",
			                                   "none") != "none")
			               else None)
			if digit_width is not None:
				assert at is not None
				digit_fixed = placement.array_count is not None
				digit_local = _member(prefix, struct.name, placement.name)
				digit_width = names.name("S", digit_width)
				digit_bytes = f"(head {digit_width} (nth Msg (inc (+ At {at}))))"
				digit_read = _parse_digits(prefix, placement, digit_bytes)
				# All of them or none, wherever the frame may cut them short:
				# Python raises BoundsError. A stated width inside the
				# struct's minimum is all there (26.1790).
				if not digit_fixed or placement.offset_bits is None \
						or past_the_minimum(struct, placement):
					digit_read = (f"(and (>= (max 0 (- (length Msg) At {at}))"
					              f" {digit_width}) {digit_read})")
				out.append(f"# {placement.path}: "
				           + (f"{placement.array_count} digits at {at}" if digit_fixed
				              else f"digits at {at}, as many as the message says")
				           + f", a {placement.type_name} in base {placement.radix}\n"
				           f"(de {digit_local} (Msg At)\n"
				           f"\t(default At 0)\n"
				           f"\t{digit_read} )")
				digit_call = names.name("V", digit_read, placement.name)
				read[placement.name]  = f"(or {digit_call} 0)"
				calls[placement.name] = f"(or ({digit_local} Msg At) 0)"
				if "Arg_" not in names.bound(digit_read):
					free[placement.name] = calls[placement.name]
				if digit_fixed:
					cursor, pending = _past(at, 0, placement.size_bits)
					cursor = names.name("C", cursor or "0", ends)
					need, _ = _past(need_at, 0, placement.size_bits)
				else:
					sizes[placement.name] = digit_width
					cursor = names.name(
						"C", f"(min (+ {at} {digit_width}) (- (length Msg) At))",
						ends)
					need = (None if need_at is None
					        else f"(+ {need_at} {digit_width})")
				digit_spelled = _spelling(
					prefix, placement,
					names.name("V", digit_bytes, f"the digits of {placement.name}"))
				if digit_spelled is not None:
					checks.append(f"\t\t{digit_spelled}")
				checks.append(f"\t\t{digit_call}")
				digit_bounds = _text_bounds(struct, placement, digit_call, env)
				if digit_bounds is None:
					complete = _without(missing, f"{placement.path}, whose constraints it cannot state")
				checks += digit_bounds or []
				continue
			# One a later version added: its bytes are there where the
			# message's version says so, and a message older than it ends
			# before them (19.4, 26.1752). Append-only puts it last.
			aged: str | None = None
			if direct and placement.since is not None \
					and _versioned(placement) \
					and placement.version_field in read \
					and at is not None and not bit and not pending:
				aged = f"(>= {read[placement.version_field or '']}" \
				       f" {placement.since})"
				placement = replace(placement, since=None)
			marked = _marked(schema, struct, placement, env)
			reason = _readable(struct, placement, marked is not None) \
				if at is not None \
				else "its offset is one this slice cannot follow"
			# The marker itself: its bytes as they stand, big-endian, which
			# is what a member hands a struct taking its order, and one of
			# the values it declares, as `validate` asks (8.3, 26.1609).
			marker_decl = next((one for one in schema.decls
			                 if isinstance(one, ast.EndianMarkerDecl)
			                 and one.name == placement.type_name), None) \
				if placement.kind == "marker" else None
			if direct and marker_decl is not None and at is not None \
					and not bit and placement.size_bits % BITS_PER_BYTE == 0:
				marker_width = placement.size_bits // BITS_PER_BYTE
				marker_name = _member(prefix, struct.name, placement.name)
				marker_read = (f"(let O (+ At {at}) (if (>= (- (length Msg) O) {marker_width})"
				         f" ({prefix}_read_be Msg O {marker_width}) 0))")
				out.append(f"# {placement.path}: the marker at {at}, as it stands\n"
				           f"(de {marker_name} (Msg At)\n\t(default At 0)\n\t{marker_read} )\n")
				call = names.name("V", marker_read, placement.name)
				read[placement.name]  = call
				calls[placement.name] = f"({marker_name} Msg At)"
				free[placement.name]  = calls[placement.name]
				marker_values = [*marker_literals(marker_decl, "little", env),
				          *marker_literals(marker_decl, "big", env)]
				checks.append(f"\t\t(member {call}"
				              f" '({' '.join(map(str, marker_values))}))")
				continue
			if aged is not None:
				# Counted on from what came before it, not from its own
				# place: that is where it stands only in a message that
				# carries it and all before it.
				span = names.name(
					"S", f"(if {aged} {placement.size_bits // BITS_PER_BYTE} 0)")
				cursor = None if cursor is None else names.name(
					"C", f"(min (+ {cursor} {span}) (- (length Msg) At))", ends)
				need = None if need is None else f"(+ {need} {span})"
			elif direct and placement.peek:
				# Read and not spent: what follows starts here too -- past
				# its lead, which is spent (0057). One at a
				# known offset has to be there, as the struct's least size
				# says; one behind a run is not asked after.
				# Behind a lead it is asked after, as Python asks it.
				if this_led:
					cursor = at
				if (placement.offset_bits is not None or this_led) \
						and at is not None:
					checks.append(f"\t\t(>= (- (length Msg) At {at})"
					              f" {(bit + placement.size_bits + 7) // 8})")
			elif direct:
				# What follows: past a whole-byte member of one size, or
				# lost.
				size = placement.size_bits
				if at is not None and placement.size_max_bits == size \
						and size is not None and placement.kind != "variant" \
						and not placement.shares_byte:
					cursor, pending = _past(at, bit, size)
					cursor = names.name("C", cursor or "0", ends)
					need, _ = _past(need_at, bit, size)
				else:
					cursor, need, pending = None, None, 0
			# A byte-run enum, PNG's `chunk_type : u8[4]`: its bytes, and
			# its word, the run read first byte most significant, which an
			# arm and a rule compare (26.1468) -- 0 where the frame does not
			# hold it all, as Python's is.
			word = run_word(env.byte_enums, placement) \
				if direct and reason is not None and at is not None \
				and not bit and placement.offset_bits is not None else None
			if word is not None:
				local = _member(prefix, struct.name, placement.name)
				load  = (f"(let O (+ At {at}) (if (>= (- (length Msg) O) {word})"
				         f" ({prefix}_read_be Msg O {word}) 0))")
				# Its bytes as any run of them, and how many it says.
				out.append(f"# {placement.path}: a {placement.type_name}, {word}"
				           f" bytes at {at}, and its word\n"
				           f"(de {local}:len (Msg At)\n\t(default At 0)\n"
				           f"\t{word} )\n"
				           f"(de {local} (Msg At)\n\t(default At 0)\n"
				           f"\t(head {word} (nth Msg (inc (+ At {at})))) )\n"
				           f"(de {local}:word (Msg At)\n\t(default At 0)\n"
				           f"\t{load} )\n")
				call = names.name("V", load, placement.name)
				read[placement.name]  = call
				calls[placement.name] = f"({local}:word Msg At)"
				free[placement.name]  = calls[placement.name]
				members = closed.get(placement.type_name or "")
				if members is None:
					complete = _without(missing, f"{placement.path}, an enum it cannot hold to its members")
				elif members:
					checks.append(f"\t\t(member {call}"
					              f" '({' '.join(map(str, members))}))")
				if {attr.name for attr in placement.attrs}:
					complete = _without(missing, f"{placement.path}, whose constraints it cannot state")
				continue
			if reason is not None:
				out.append(f"# No getter for {placement.path}: {reason}.")
				complete = _without(missing, f"{placement.path}, which it cannot read")
				continue
			assert at is not None
			text, load = (_bit_getter(prefix, struct, placement, at, bit)
			              if bit or _in_bits(placement)
			              else _getter(prefix, struct, placement, at, marked))
			packed = None
			if placement.scalar is not None and placement.scalar.is_bcd:
				text, load, packed = _bcd(prefix, struct, placement, at, bit,
				                          marked)
			asked_before = len(checks)
			if aged is not None:
				# NIL where the version has no such member, and where it has
				# and the frame stops before it, as Python raises for both;
				# 0 behind a member the data sizes, as every scalar there.
				held = f" (>= (- (length Msg) At {at})" \
				       f" {placement.size_bits // BITS_PER_BYTE})" \
					if placement.offset_bits is not None else ""
				text = text.replace(load, f"(and {aged}{held} {load})")
			out.append(text)
			call = names.name("V", load, placement.name)
			# Each digit a decimal one, as Python's `bcd_valid` asks.
			if packed is not None:
				checks.append(f"\t\t{packed}")
			# One that may not be there is read by what its own version or a
			# later one brings, which asks for the version first (26.1792).
			read[placement.name] = call
			if aged is None:
				calls[placement.name] = \
					f"({_member(prefix, struct.name, placement.name)} Msg At)"
			# Read by a parent without the arguments, where it asks none:
			# DHCP's option length, before its value (26.1575).
			if "Arg_" not in names.bound(text) and aged is None:
				free[placement.name] = calls[placement.name]
			stated = _constraints(struct, placement, env, read)
			if stated is None:
				complete = _without(missing, f"{placement.path}, whose constraints it cannot state")
				continue
			# A closed enum is a check: one of its members, as `validate`
			# asks; `default = pass` is none.
			if placement.type_name in enums:
				members = closed.get(placement.type_name or "")
				if members is None:
					complete = _without(missing, f"{placement.path}, an enum it cannot hold to its members")
					continue
				if members:
					checks.append(f"\t\t(member {call}"
					              f" '({' '.join(map(str, members))}))")
			for kind, value in stated:
				test = {"must_eq": f"(= {call} {value})",
				        "min": f"(>= {call} {value})",
				        "max": f"(<= {call} {value})"}[kind]
				checks.append(f"\t\t{test}")
			if aged is not None and checks[asked_before:]:
				# Not there is not wrong.
				tests = " ".join(one.strip() for one in checks[asked_before:])
				checks[asked_before:] = [f"\t\t(or (not {aged}) (and {tests}))"]
		if late is not None:
			cursor, need = _aged(late, out, checks, names, cursor, need, sizes)
		if need is not None and cursor is not None and not pending \
				and not layout.is_fixed_size:
			extents.add(struct.name)
			has_extent.add(struct.name)
			nest = nests.get(struct.name)
			deep = f"{prefix}_deep{nest.suffix}" if nest is not None else ""
			body = need if nest is None else (
				# Past the bound it is the rest of the frame, as the others
				# say (26.1127); `situ_deep` is bound anew at each level.
				f"(if (> (or {deep} 0) {nest.measured})\n"
				f"\t\t(prog (setq *{prefix}_reach (max *{prefix}_reach {deep}))"
				" (- (length Msg) At))\n"
				+ (f"\t\t(let {deep} (inc (or {deep} 0))\n"
				   f"\t\t\t{names.bound(need)} ) )" if taken else
				   # What it is handed is no part of the key, so one that
				   # takes an argument is measured each time.
				   f"\t\t({prefix}_once (+ {list(nests).index(struct.name) + 1}"
				   f" (* {len(nests)} At)) (or {deep} 0) {nest.measured}\n"
				   f"\t\t\t(let {deep} (inc (or {deep} 0))\n"
				   f"\t\t\t{names.bound(need)} ) ) )"))
			out.append(f"# How many bytes {struct.name} declares it occupies,"
			           " runs as their lengths say.\n"
			           f"(de {prefix}_{struct.name}:extent (Msg At)\n"
			           f"\t(default At 0)\n\t{body} )")
		# What a parent reads of it by name is read without its arguments,
		# so of a struct that takes some, only what asks none of them.
		reads[struct.name] = free if taken else calls
		for placement in layout.placements:
			if taken:
				break
			if placement.kind == "variant" and placement.path not in placed \
					and placement.path == f"{struct.name}.{placement.name}":
				variants.append((struct, placement))
		# Its place here; whether it may validate what it built is known below.
		builds = len(out)
		out.append("")
		chained: str | None = None
		if follow_of(schema, structs_by_name, struct) is not None:
			chain = _chain(prefix, schema, structs_by_name, struct,
			               "\n".join(out), constants)
			if isinstance(chain, str):
				complete = _without(missing, f"its `follow`, as {chain}")
				chained = ""
			else:
				out.append(chain[0])
				chained = chain[1]
		rules = _rules(prefix, schema, struct, read, constants, places, reads,
		               structs_by_name, "\n".join(out), {
			               **sizes, "": str(layout.size_bytes)
			               if layout.is_fixed_size else need or "NIL"},
		               chained)
		if rules is None:
			complete = _without(missing, "a rule it cannot ask")
		else:
			checks += rules
		if complete and (layout.is_fixed_size or need is not None
		                 and cursor is not None and not pending):
			if "remaining" in read \
					or any(rule.severity is ast.Severity.REFUSE
			       and re.search(r"\bremaining\b", expr_to_source(rule.expr))
			       for rule in messages(schema, struct.name)):
				framed.add(struct.name)
			else:
				validated.add(struct.name)
			has_validate.add(struct.name)
		if complete and layout.is_fixed_size:
			body = "\n".join(checks) if checks else "\t\tT"
			text = (f"(and\n\t\t({prefix}_{struct.name}_fits Msg At)\n"
			        f"{body} )")
			# One that holds itself does so by `at`, and its links are
			# followed as deep as a nesting is (26.1750).
			if struct.name in nests:
				text = _level(prefix, nests[struct.name], names.bound(text))
			out.append(f"# Every constraint {struct.name} states, each a"
			           " comparison.\n"
			           f"(de {prefix}_{struct.name}_validate (Msg At)\n"
			           f"\t(default At 0)\n"
			           f"\t{text} )")
		elif complete and need is not None and cursor is not None \
				and not pending:
			body  = "\n".join(checks)
			takes = ((before_pad or need) if struct.name not in nests
			         else f"({prefix}_{struct.name}:extent Msg At)")
			text  = (f"(and\n\t\t(>= (- (length Msg) At) {takes})"
			         + (f"\n{body}" if body else "") + " )")
			if struct.name in nests:
				text = _level(prefix, nests[struct.name], names.bound(text))
			out.append(f"# Every constraint {struct.name} states, and its"
			           " declared extent within the frame.\n"
			           f"(de {prefix}_{struct.name}_validate (Msg At)\n"
			           f"\t(default At 0)\n\t{text} )")
		else:
			why = "; ".join(missing[:3]) + ("; and more" if missing[3:] else "") \
				if missing else "no extent it can measure"
			out.append(f"# No validate for {struct.name}: {why}.")
		out[builds] = _builder(prefix, struct, ruled, enums,
		                       struct.name in has_validate
		                       and (layout.is_fixed_size or not taken),
		                       {attr.name for attr in
		                        struct_attrs.get(struct.name, ())},
		                       schema, env)
		# A size it cannot measure is no size: `NIL` is below every number
		# in PicoLisp, and sPLT's `bytes_after` held of every body.
		measured = (str(layout.size_bytes) if layout.is_fixed_size else need)
		said = _messages(prefix, schema, struct, read, constants, places,
		                 reads, structs_by_name, "\n".join(out),
		                 {**sizes, **({"": measured} if measured else {})})
		if said is not None:
			out.append(said)
		out.extend(_lets(prefix, schema, struct, structs_by_name, read, constants))
		out[begun:] = [names.bind("\n".join(out[begun:]) + "\n").rstrip("\n")]
		if taken:
			out[begun:] = [_taking("\n".join(out[begun:]), prefix,
			                       struct.name, taken)]
		out.append("")
	for struct, placement in variants:
		out.extend(_arms(prefix, struct, placement, resolved.structs,
		                 extents))
	# A `join` (26.1508): where this file walks the run and reads what the
	# condition and the take ask, as the other four join; said otherwise.
	for struct in resolved.structs.values():
		for joined in join_of(schema, resolved.structs, struct):
			out.append(_join(prefix, struct, joined, "\n".join(out),
			                 constants))
	out[5:] = [_within("\n".join(out[5:]), prefix, resolved.structs)]
	# The runtime's functions are not held: each is called from one that is.
	out[5:] = [_held("\n".join(out[5:]), prefix)]
	if nests:
		out[4:4] = [ONCE.format(p=prefix)]
	if f"({prefix}_indexed " in "\n".join(out):
		out[4:4] = [INDEXED.format(p=prefix)]
	if f"({prefix}_before " in "\n".join(out):
		out[4:4] = [BEFORE.format(p=prefix)]
	out[4:4] = [*varint.runtime(prefix, families),
	            *_words(prefix, env.grammars, "\n".join(out))]
	return (Emitted(_reached("\n".join(out), prefix) + "\n", name),
	        has_extent, has_validate)

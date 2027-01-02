#include "situ_walk.h"

/* Section tags, from `image_section_tag` in std/image.situ. Only the ones
 * this build reads are named; a tag it does not know is skipped, which is
 * what the directory is for. */
#define TAG_STRUCTS    1u
#define TAG_PLACEMENTS 2u
#define TAG_CODE       3u
#define TAG_ARMS       5u
#define TAG_DELIMITERS 6u
#define TAG_REGIONS    7u
#define TAG_VARINTS    9u
#define TAG_MARKERS    14u
#define TAG_CONSTRAINTS 15u
#define TAG_ENUM_VALUES 16u
#define TAG_VERSIONS   17u
#define TAG_TLVS       10u
#define TAG_TLV_RULES  24u
/* The tags a `tlv` region knows and what its policies say of each. */
#define TAG_TLV_KNOWN  35u
/* The rules over a run's elements a `when` asks (26.1170). */
#define TAG_RUN_RULES  36u
/* A `tlv` region's part programs and the parts read on from after its tag
 * (26.1262): placement, slot, program; placement, slot, value, bytes,
 * bias. */
#define TAG_TLV_PARTS   37u
#define TAG_TLV_EXTENDS 38u
/* The DFAs `[matches]` holds a run to, as records in a blob (26.1473):
 * `u16 states, u16 classes, i32 dead`, the 256-byte class map, the
 * accepting bits padded to two bytes, and a `u16` table, row-major. */
#define TAG_GRAMMARS    39u
/* A `follow` (26.1475): owner, run, condition, offset, hops, total. */
#define TAG_FOLLOWS     40u
#define FOLLOW_READS    24u
#define TAG_RULE_OUTERS 41u
#define RULE_OUTER_READS 28u
/* An outer row's run where it reads the element being asked (26.1548). */
#define RULE_THIS_ELEMENT 0xFFFFFFFEu
/* And of the element before it, kept from it (26.1571). */
#define RULE_ELEMENT_BEFORE 0xFFFFFFFDu
#define RULE_ELEMENT_HOLDS 0xFFFFFFFCu
#define TLV_PART_READS   12u
#define TLV_EXTEND_READS 24u
/* The most decoded parts a region may have for this walk to hold them. */
#define TLV_PARTS_MAX    8u
#define RUN_RULE_READS 20u	/* run, element, kind, body, key */
/* The most keys `unique` keeps: this walker allocates nothing, and the
 * Python walker declines at the same count so the two agree. */
#define RULE_UNIQUE_MOST 256u
/* The most reads of its enclosing struct one rule body makes (26.1487). */
#define RULE_OUTER_MOST  16u
#define TAG_INDEXES    11u
#define TAG_DEPTHS     21u
#define TAG_PINNED_RUNS 20u
#define TAG_SKIPS      22u
#define TAG_MESSAGES   25u
#define TAG_ARGUMENTS  28u
#define TAG_HOLDS      29u
#define TAG_ORDERINGS  30u
/* Known kinds this walker does not read (see the loader). */
#define TAG_STRINGS        4u
#define TAG_CODECS         8u
#define TAG_WHITESPACE    23u
#define TAG_TAGS          26u
#define TAG_KERNEL_TABLES 27u
#define TAG_LETS          31u
#define TAG_REGISTRY       32u
#define TAG_REGISTRY_WORDS 33u
#define TAG_NAMES          12u
/* Bit 0 of a directory entry's flags: a tag a walker may skip (26.991). */
#define SECTION_ANCILLARY  1u
#define TAG_RELATIONS  18u
#define TAG_RELATION_MUSTS 19u

#define HEADER_BYTES  20u
#define SECTION_BYTES 16u

/* How far into a row this build reads, per table. Not the record's declared
 * width -- these are what `situ_walk_members`, `situ_walk_placement_at`,
 * `situ_walk_varint` and `situ_walk_scan` touch, and a row narrower than its
 * entry here would be read past. `fits` bounds the *table*, which leaves
 * exactly this hole at the last row of it. */
#define STRUCT_READS     8u
#define PLACEMENT_READS 50u
#define VARINT_READS    11u
#define DELIMITER_READS 32u
#define ARM_READS       21u
#define CONSTRAINT_READS 13u
#define ENUM_VALUE_READS 12u
#define MARKER_READS    16u	/* `<IqI`: placement, i64 sentinel, pad */
#define REGION_READS    13u	/* `<IIIB3x`: placement, owner, codec, flags */
#define REGION_NESTED   8u	/* `<IIIB3x`'s flags: inside another member */
#define VERSION_READS    8u	/* `<II`: shape, version-field placement */
#define DEPTH_READS     12u	/* `<III`: shape, depth, limit */
/* `<IIIIB`: name, text, owner shape, code offset, severity (0051). */
#define MESSAGE_READS   17u
#define INDEX_READS     13u	/* `<IIIB`: placement, bits, code, base */
#define ARGUMENT_READS  12u	/* `<III`: placement, parameter, code */
#define HOLDS_READS      8u	/* `<II`: placement, shape */
#define ORDERING_READS  18u	/* `<IIIIBB`: placement, stride, key at, width, kind, little */
/* How many arguments a parent may hand one child (0068), which sizes the
 * array a descent keeps them in. A child taking more is UNSUPPORTED. */
#define SITU_WALK_ARGUMENTS_MAX 8u

/* What an argument's row says of the run it is for (26.1897): the value is by
 * the element's own index, and an element of no bytes does not end the run. */
#define ARGUMENT_BY_INDEX 1u
#define ARGUMENT_PASSES   2u

/* How many elements of no bytes a run may pass, beside eight for each byte of
 * its frame: `traverse.EMPTIES`. */
#define RUN_EMPTIES 65536u
#define TLV_READS       15u	/* to the tag's decode parameters */
/* And to the identity program, which a region's policies need; a row
 * shorter than this has none, and those policies are declined. */
#define TLV_IDENTITY_READS 20u
/* And to the tag that ends the region, bit 4 of the flags saying there is
 * one (26.1261); a shorter row walks such a region to the frame's end. */
#define TLV_END_READS 28u
#define TLV_HAS_END   16u
#define TLV_KNOWN_READS 13u	/* placement, tag and its flags */
#define TLV_RULE_READS  23u	/* to the length's, likewise */
#define TLV_RULE_COMPUTED_READS 28u	/* to a computed size's program */
#define SKIP_READS       5u	/* `<IB3x`: placement, one byte of the set */
#define PINNED_READS    32u	/* `<IB27s`: placement, length, octets */
#define PINNED_OCTETS   27u

/* The image is little endian by declaration (`endian little` in
 * image.situ): it is produced and consumed by the same toolchain, so there
 * is nothing to negotiate and no marker to read. */
static uint32_t u32_at(const uint8_t *at)
{
	return (uint32_t)at[0] | ((uint32_t)at[1] << 8)
	     | ((uint32_t)at[2] << 16) | ((uint32_t)at[3] << 24);
}

static uint16_t u16_at(const uint8_t *at)
{
	return (uint16_t)((uint32_t)at[0] | ((uint32_t)at[1] << 8));
}

static int64_t i64_at(const uint8_t *at)
{
	uint64_t held = 0;
	for (unsigned i = 0; i < 8u; i++) {
		held |= (uint64_t)at[i] << (8u * i);
	}
	return (int64_t)held;
}

/* A section's extent has to fit the image before anything indexes it. The
 * image is the least trusted input here, and a table that runs off the end
 * is the first thing a hostile one would try. */
static int fits(uint32_t offset, uint32_t count, uint32_t stride,
                uint32_t len)
{
	if (stride != 0u && count > (0xffffffffu / stride)) {
		return 0;
	}
	const uint32_t span = count * stride;
	return offset <= len && span <= len - offset;
}

/* Every section the directory names, into `out`; `situ_walk_open` then asks
 * for the core tables, which rows attached beside an image do not carry. */
static situ_walk_err read_sections(situ_walk_image *out,
                                   const uint8_t *image, uint32_t len)
{
	if (out == NULL || image == NULL || len < HEADER_BYTES) {
		return SITU_WALK_MALFORMED;
	}
	if (image[0] != 'S' || image[1] != 'I' || image[2] != 'T'
	                || image[3] != 'U') {
		return SITU_WALK_MALFORMED;
	}
	if (u16_at(image + 4) != 10u) {
		return SITU_WALK_MALFORMED;	/* a format this build predates */
	}
	if (u32_at(image + 8) != len) {
		return SITU_WALK_MALFORMED;
	}

	const uint32_t count     = u32_at(image + 12);
	const uint32_t directory = u32_at(image + 16);
	if (!fits(directory, count, SECTION_BYTES, len)) {
		return SITU_WALK_MALFORMED;
	}

	/* Everything at once, rather than a field per table. A section the image
	 * does not carry leaves its entry untouched by the loop below, so an
	 * absent table has to read as empty -- and the varint table was added to
	 * the struct and to the loop and not to the list that used to stand here.
	 * An image without varints then searched whatever the caller's stack held,
	 * which is a segfault under a memset of 0xAA and passed here for as long
	 * as that stack happened to be zero. A list of what to clear is a list
	 * that goes stale; this cannot. */
	*out = (situ_walk_image){0};
	out->image     = image;
	out->image_len = len;

	for (uint32_t i = 0u; i < count; i++) {
		const uint8_t *entry = image + directory + i * SECTION_BYTES;
		/* A `u16` tag and a `u16` of flags, read as one little-endian word
		 * as they were written (26.991). */
		const uint32_t kind   = u32_at(entry) & 0xFFFFu;
		const int      spare  = (u32_at(entry) >> 16 & SECTION_ANCILLARY) != 0u;
		const uint32_t offset = u32_at(entry + 4);
		const uint32_t items  = u32_at(entry + 8);
		const uint32_t stride = u32_at(entry + 12);

		if (!fits(offset, items, stride, len)) {
			return SITU_WALK_MALFORMED;
		}

		/* A tag this build does not know is skipped where the image marks
		 * it ancillary and refused where it is critical, as PNG treats a
		 * chunk (26.991). Skipping every unknown tag was the first rule, and
		 * a section that carries a check -- `image_ordering` -- then passed
		 * its refusals as clean in a walker that predated it.
		 *
		 * A tag it *does* know is checked against the width this build reads
		 * out of a row, which `fits` cannot do for it: that bounds the table,
		 * and a record shorter than the fields read from it runs off the end
		 * of the last row rather than off the end of the table. A stride
		 * wider than this build expects is fine and is how the format grows.
		 */
		if (kind == TAG_STRUCTS) {
			if (stride < STRUCT_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->structs       = image + offset;
			out->struct_count  = items;
			out->struct_stride = stride;
		} else if (kind == TAG_PLACEMENTS) {
			if (stride < PLACEMENT_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->placements       = image + offset;
			out->placement_count  = items;
			out->placement_stride = stride;
		} else if (kind == TAG_CODE) {
			out->code     = image + offset;
			out->code_len = items * stride;
		} else if (kind == TAG_GRAMMARS) {
			out->grammars     = image + offset;
			out->grammars_len = items * stride;
		} else if (kind == TAG_FOLLOWS) {
			if (stride < FOLLOW_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->follows       = image + offset;
			out->follow_count  = items;
			out->follow_stride = stride;
		} else if (kind == TAG_VARINTS) {
			if (stride < VARINT_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->varints       = image + offset;
			out->varint_count  = items;
			out->varint_stride = stride;
		} else if (kind == TAG_ARMS) {
			if (stride < ARM_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->arms       = image + offset;
			out->arm_count  = items;
			out->arm_stride = stride;
		} else if (kind == TAG_RELATIONS) {
			/* `(name, request, response, first, count)`: five words. */
			if (stride < 20u) {
				return SITU_WALK_MALFORMED;
			}
			out->relations       = image + offset;
			out->relation_count  = items;
			out->relation_stride = stride;
		} else if (kind == TAG_RELATION_MUSTS) {
			if (stride < 4u) {
				return SITU_WALK_MALFORMED;
			}
			out->relation_musts       = image + offset;
			out->relation_must_count  = items;
			out->relation_must_stride = stride;
		} else if (kind == TAG_CONSTRAINTS) {
			if (stride < CONSTRAINT_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->constraints       = image + offset;
			out->constraint_count  = items;
			out->constraint_stride = stride;
		} else if (kind == TAG_ENUM_VALUES) {
			if (stride < ENUM_VALUE_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->enum_values       = image + offset;
			out->enum_value_count  = items;
			out->enum_value_stride = stride;
		} else if (kind == TAG_MARKERS) {
			if (stride < MARKER_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->markers       = image + offset;
			out->marker_count  = items;
			out->marker_stride = stride;
		} else if (kind == TAG_REGIONS) {
			if (stride < REGION_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->regions       = image + offset;
			out->region_count  = items;
			out->region_stride = stride;
		} else if (kind == TAG_TLVS) {
			if (stride < TLV_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->tlvs       = image + offset;
			out->tlv_count_ = items;
			out->tlv_stride = stride;
		} else if (kind == TAG_RULE_OUTERS) {
			if (stride < RULE_OUTER_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->rule_outers       = image + offset;
			out->rule_outer_count  = items;
			out->rule_outer_stride = stride;
		} else if (kind == TAG_RUN_RULES) {
			if (stride < RUN_RULE_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->run_rules       = image + offset;
			out->run_rule_count  = items;
			out->run_rule_stride = stride;
		} else if (kind == TAG_TLV_PARTS) {
			if (stride < TLV_PART_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->tlv_parts       = image + offset;
			out->tlv_part_count  = items;
			out->tlv_part_stride = stride;
		} else if (kind == TAG_TLV_EXTENDS) {
			if (stride < TLV_EXTEND_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->tlv_extends       = image + offset;
			out->tlv_extend_count  = items;
			out->tlv_extend_stride = stride;
		} else if (kind == TAG_TLV_KNOWN) {
			if (stride < TLV_KNOWN_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->tlv_known        = image + offset;
			out->tlv_known_count  = items;
			out->tlv_known_stride = stride;
		} else if (kind == TAG_TLV_RULES) {
			if (stride < TLV_RULE_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->tlv_rules       = image + offset;
			out->tlv_rule_count  = items;
			out->tlv_rule_stride = stride;
		} else if (kind == TAG_INDEXES) {
			if (stride < INDEX_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->indexes       = image + offset;
			out->index_count   = items;
			out->index_stride  = stride;
		} else if (kind == TAG_ARGUMENTS) {
			if (stride < ARGUMENT_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->arguments       = image + offset;
			out->argument_count  = items;
			out->argument_stride = stride;
		} else if (kind == TAG_HOLDS) {
			if (stride < HOLDS_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->holds        = image + offset;
			out->holds_count  = items;
			out->holds_stride = stride;
		} else if (kind == TAG_ORDERINGS) {
			if (stride < ORDERING_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->orderings       = image + offset;
			out->ordering_count  = items;
			out->ordering_stride = stride;
		} else if (kind == TAG_DEPTHS) {
			if (stride < DEPTH_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->depths       = image + offset;
			out->depth_count  = items;
			out->depth_stride = stride;
		} else if (kind == TAG_MESSAGES) {
			if (stride < MESSAGE_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->messages       = image + offset;
			out->message_count  = items;
			out->message_stride = stride;
		} else if (kind == TAG_VERSIONS) {
			if (stride < VERSION_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->versions       = image + offset;
			out->version_count  = items;
			out->version_stride = stride;
		} else if (kind == TAG_PINNED_RUNS) {
			if (stride < PINNED_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->pinned_runs       = image + offset;
			out->pinned_run_count  = items;
			out->pinned_run_stride = stride;
		} else if (kind == TAG_SKIPS) {
			if (stride < SKIP_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->skips       = image + offset;
			out->skip_count  = items;
			out->skip_stride = stride;
		} else if (kind == TAG_DELIMITERS) {
			if (stride < DELIMITER_READS) {
				return SITU_WALK_MALFORMED;
			}
			out->delimiters       = image + offset;
			out->delimiter_count  = items;
			out->delimiter_stride = stride;
		} else if (kind == TAG_TAGS) {
			/* `(where, codec, first, last)`, and from the seventh word on
			 * `fill`, `prefix` and the order; an older row has none. */
			if (stride < 16u) {
				return SITU_WALK_MALFORMED;
			}
			out->tags       = image + offset;
			out->tag_count  = items;
			out->tag_stride = stride;
		} else if (kind == TAG_CODECS) {
			/* A row too narrow for the kernel's eight words is a codec
			 * with nothing to compute from, not a malformed image. */
			out->codecs       = image + offset;
			out->codec_count  = items;
			out->codec_stride = stride;
		} else if (kind == TAG_KERNEL_TABLES) {
			if (stride < 1024u) {
				return SITU_WALK_MALFORMED;
			}
			out->kernel_tables       = image + offset;
			out->kernel_table_count  = items;
			out->kernel_table_stride = stride;
		} else if (kind == TAG_LETS) {
			/* `(name, owner, code, bits, signed)`: three words, two bytes. */
			if (stride < 14u) {
				return SITU_WALK_MALFORMED;
			}
			out->lets       = image + offset;
			out->let_count  = items;
			out->let_stride = stride;
		} else if (kind == TAG_REGISTRY) {
			/* `image_registry_entry`, sixty bytes (0070). */
			if (stride < 60u) {
				return SITU_WALK_MALFORMED;
			}
			out->registry        = image + offset;
			out->registry_count  = items;
			out->registry_stride = stride;
		} else if (kind == TAG_REGISTRY_WORDS) {
			if (stride < 12u) {
				return SITU_WALK_MALFORMED;
			}
			out->registry_words       = image + offset;
			out->registry_word_count  = items;
			out->registry_word_stride = stride;
		} else if (kind == TAG_STRINGS) {
			/* Read for a registry's keys alone (0070); a member that needs
			 * a string is still declined where it is reached. */
			out->strings     = image + offset;
			out->strings_len = items * stride;
		} else if (kind == TAG_NAMES) {
			/* A string offset a row, structs first (26.1227). */
			if (stride < 4u) {
				return SITU_WALK_MALFORMED;
			}
			out->names       = image + offset;
			out->name_count  = items;
			out->name_stride = stride;
		} else if (kind == TAG_WHITESPACE) {
			/* What `[trim]` removes, read where a trimmed text number is
			 * parsed (26.1137). */
			if (stride < 5u) {
				return SITU_WALK_MALFORMED;
			}
			out->whitespace        = image + offset;
			out->whitespace_count  = items;
			out->whitespace_stride = stride;
		} else if (!spare) {
			return SITU_WALK_UNSUPPORTED;	/* critical, and not known here */
		}
	}
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_open(situ_walk_image *out,
                             const uint8_t *image, uint32_t len)
{
	const situ_walk_err err = read_sections(out, image, len);
	if (err != SITU_WALK_OK) {
		return err;
	}
	return (out->structs == NULL || out->placements == NULL)
	        ? SITU_WALK_MALFORMED : SITU_WALK_OK;
}

situ_walk_err situ_walk_members(const situ_walk_image *image, uint32_t shape,
                                uint32_t *first, uint32_t *count)
{
	if (shape >= image->struct_count) {
		return SITU_WALK_BOUNDS;
	}
	const uint8_t *entry = image->structs + shape * image->struct_stride;
	*first = u32_at(entry);
	*count = u32_at(entry + 4);

	if (*first > image->placement_count
	                || *count > image->placement_count - *first) {
		return SITU_WALK_MALFORMED;
	}
	return SITU_WALK_OK;
}

/* How many of `shape`'s members are arguments, and which ordinal `index` is.
 *
 * One pass answering both, because every caller wants one of them and the
 * loop is the same: `situ_walk_acquire` counts, and a read of a parameter
 * needs its position in the list the caller supplied. `ordinal` is left
 * alone where `index` is not a member of `shape` or is not a parameter, and
 * a caller that asked for one checks the count it gets back against it.
 *
 * Declaration order is the placement table's order, which is what makes an
 * argument positional in both walkers without either needing the names in
 * the image's optional tail. */
static situ_walk_err parameters_of(const situ_walk_image *image,
                                   uint32_t shape, uint32_t index,
                                   uint32_t *count, uint32_t *ordinal)
{
	uint32_t first = 0u;
	uint32_t held  = 0u;
	uint32_t seen  = 0u;
	situ_walk_err err = situ_walk_members(image, shape, &first, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}

	for (uint32_t i = 0u; i < held; i++) {
		situ_walk_placement member;

		err = situ_walk_placement_at(image, first + i, &member);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if ((member.text_flags & SITU_WALK_PARAMETER) == 0u) {
			continue;
		}
		if (ordinal != NULL && first + i == index) {
			*ordinal = seen;
		}
		seen++;
	}
	*count = seen;
	return SITU_WALK_OK;
}

/* The value the caller supplied for parameter `index` of `shape`.
 *
 * SITU_WALK_ARGUMENT where they supplied none, and never a zero: the layout
 * after a `[stream]` parameter is a function of it, so a value nobody gave
 * is a layout nobody chose. Refused here as well as in
 * `situ_walk_acquire`, so a caller that skipped the door cannot get a
 * defaulted answer through the window. */
static situ_walk_err argument_of(const situ_walk_image *image, uint32_t shape,
                                 uint32_t index, uint64_t *out)
{
	uint32_t count   = 0u;
	uint32_t ordinal = SITU_WALK_NONE;
	const situ_walk_err err = parameters_of(image, shape, index, &count,
	                                        &ordinal);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (ordinal == SITU_WALK_NONE) {
		/* `index` is a parameter of some other struct, so this walk has no
		 * argument for it. A nested struct cannot take one yet -- the
		 * parent's accessor would have nothing to pass -- so this is a
		 * malformed ask rather than a missing argument. */
		return SITU_WALK_UNSUPPORTED;
	}
	if (image->args == NULL || shape != image->arg_shape
	                || ordinal >= image->arg_count) {
		return SITU_WALK_ARGUMENT;
	}
	*out = (uint64_t)image->args[ordinal];
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_acquire(situ_walk_image *image, uint32_t shape,
                                const int64_t *args, uint32_t count)
{
	uint32_t held = 0u;
	const situ_walk_err err = parameters_of(image, shape, SITU_WALK_NONE,
	                                        &held, NULL);

	if (err != SITU_WALK_OK) {
		return err;
	}
	if (count != held) {
		return SITU_WALK_ARGUMENT;
	}
	image->args      = args;
	image->arg_count = count;
	image->arg_shape = shape;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_placement_at(const situ_walk_image *image,
                                     uint32_t index,
                                     situ_walk_placement *out)
{
	if (index >= image->placement_count) {
		return SITU_WALK_BOUNDS;
	}
	const uint8_t *at = image->placements + index * image->placement_stride;

	out->kind         = at[0];
	out->endian       = at[1];
	out->bit_order    = at[2];
	out->flags        = at[3];
	out->offset_bits  = u32_at(at + 4);
	out->size_bits    = u32_at(at + 8);
	out->size_max_bits = u32_at(at + 12);
	out->element_bits = u32_at(at + 16);
	out->array_count  = u32_at(at + 20);
	out->size_code    = u32_at(at + 24);
	out->type_struct  = u32_at(at + 28);
	out->located_code = u32_at(at + 32);
	out->repeat_code  = u32_at(at + 36);
	out->radix        = at[40];
	out->text_flags   = at[41];
	out->radix_digits = u16_at(at + 42);
	out->repeat_cap   = u16_at(at + 46);
	out->pad_to       = u16_at(at + 48);
	return SITU_WALK_OK;
}

/* -- delimiters --------------------------------------------------------- */

/* What a record can hold, from `DELIMITER_BYTES` in `situc/pack.py`: four
 * words, a length byte, and fifteen bytes of delimiter. */
#define DELIMITER_MAX 15u

static const uint8_t *table_row(const uint8_t *table, uint32_t count,
                                uint32_t stride, uint32_t index)
{
	uint32_t low  = 0u;
	uint32_t high = count;

	/* Sorted by placement, which the image format guarantees precisely so
	 * that a walker can search rather than build a reverse map in an arena
	 * it may not have. */
	while (low < high) {
		const uint32_t mid = low + (high - low) / 2u;
		const uint8_t *at  = table + mid * stride;
		const uint32_t who = u32_at(at);

		if (who == index) {
			return at;
		}
		if (who < index) {
			low = mid + 1u;
		} else {
			high = mid;
		}
	}
	return NULL;
}

/* The first pinned row for a placement. `table_row` binary-searches and
 * lands on any of them; the rows are consecutive, which is what lets a walk
 * read them all without the record carrying an index. */
static const uint8_t *first_pinned(const situ_walk_image *image,
                                   uint32_t index)
{
	const uint8_t *at = table_row(image->pinned_runs,
	                              image->pinned_run_count,
	                              image->pinned_run_stride, index);
	if (at == NULL) {
		return NULL;
	}
	while (at > image->pinned_runs
	                && u32_at(at - image->pinned_run_stride) == index) {
		at -= image->pinned_run_stride;
	}
	return at;
}

/* One arm against the member's bytes, folded where the SET says so. */
static int same_run(const uint8_t *arm, uint32_t arm_len,
                    const uint8_t *data, uint32_t len, int fold)
{
	if (arm_len != len) {
		return 0;
	}
	for (uint32_t i = 0u; i < len; i++) {
		uint8_t a = arm[i];
		uint8_t b = data[i];

		if (fold) {
			if (a >= 'A' && a <= 'Z') {
				a = (uint8_t)(a - 'A' + 'a');
			}
			if (b >= 'A' && b <= 'Z') {
				b = (uint8_t)(b - 'A' + 'a');
			}
		}
		if (a != b) {
			return 0;
		}
	}
	return 1;
}

static const uint8_t *delimiter_rules(const situ_walk_image *image,
                                      uint32_t index)
{
	return table_row(image->delimiters, image->delimiter_count,
	                 image->delimiter_stride, index);
}

/* Every alternative a member ends at: the run of consecutive rows the packer
 * wrote for one placement.
 *
 * `until "," | "]" | "}"` is three rows of one table rather than a record
 * carrying a count, which costs the format nothing -- the table is sorted by
 * placement and already searched. What it costs a READER is this function:
 * `table_row` finds one of the equal rows and which one is a property of a
 * binary search, so the first has to be walked back to.
 *
 * `*first` is that row and `*count` how many follow it, both zero where the
 * member is not delimited. */
static void delimiter_span(const situ_walk_image *image, uint32_t index,
                           const uint8_t **first, uint32_t *count)
{
	const uint8_t *found = delimiter_rules(image, index);

	*first = NULL;
	*count = 0u;
	if (found == NULL) {
		return;
	}

	const uint32_t stride = image->delimiter_stride;
	const uint8_t *at     = found;

	while (at > image->delimiters
	       && u32_at(at - stride) == index) {
		at -= stride;
	}
	*first = at;

	const uint8_t *end = image->delimiters
	                     + (size_t)image->delimiter_count * stride;
	while (at < end && u32_at(at) == index) {
		*count += 1u;
		at     += stride;
	}
}

/* -- leads (`skip`) ------------------------------------------------------ */

/* Every byte a member's lead may be made of: the run of consecutive rows the
 * packer wrote for one placement, exactly as `delimiter_span` collects a
 * member's alternatives and for the same reason -- `table_row` finds one of
 * the equal rows and which one is a property of a binary search. */
static void skip_span(const situ_walk_image *image, uint32_t index,
                      const uint8_t **first, uint32_t *count)
{
	const uint8_t *found = table_row(image->skips, image->skip_count,
	                                 image->skip_stride, index);

	*first = NULL;
	*count = 0u;
	if (found == NULL) {
		return;
	}

	const uint32_t stride = image->skip_stride;
	const uint8_t *at     = found;

	while (at > image->skips && u32_at(at - stride) == index) {
		at -= stride;
	}
	*first = at;

	const uint8_t *end = image->skips
	                     + (size_t)image->skip_count * stride;
	while (at < end && u32_at(at) == index) {
		*count += 1u;
		at     += stride;
	}
}

/* How many bytes of a member's declared set stand at `at`.
 *
 * A membership test repeated, where a scan matches a sequence: it stops at
 * the first byte that is NOT in the set. Those bytes are the member's own --
 * a struct's members partition its bytes exactly and the lead cannot belong
 * to the member before it, which is finished -- so this is part of the
 * member's SPAN and no part of its size. */
static uint32_t lead_bytes(const situ_walk_image *image,
                           const uint8_t *message, uint32_t len,
                           uint32_t index, uint32_t at)
{
	const uint8_t *rows  = NULL;
	uint32_t       count = 0u;

	skip_span(image, index, &rows, &count);
	if (rows == NULL || at > len) {
		return 0u;
	}

	const uint32_t stride = image->skip_stride;
	uint32_t       i      = 0u;

	while (at + i < len) {
		const uint8_t byte = message[at + i];
		uint32_t      d;

		for (d = 0u; d < count; d++) {
			if (byte == rows[(size_t)d * stride + 4u]) {
				break;
			}
		}
		if (d == count) {
			break;
		}
		i += 1u;
	}
	return i;
}

static int delimiter_at(const uint8_t *message, const uint8_t *delim,
                        uint32_t width)
{
	for (uint32_t i = 0u; i < width; i++) {
		if (message[i] != delim[i]) {
			return 0;
		}
	}
	return 1;
}

situ_walk_err situ_walk_scan(const situ_walk_image *image,
                             const uint8_t *message, uint32_t len,
                             uint32_t index, uint32_t at,
                             uint32_t *content, int *terminated,
                             uint32_t *took)
{
	const uint8_t *rules = NULL;
	uint32_t       alts  = 0u;

	delimiter_span(image, index, &rules, &alts);
	if (rules == NULL) {
		return SITU_WALK_UNSUPPORTED;
	}

	const uint32_t stride = image->delimiter_stride;
	const uint32_t quote  = u32_at(rules + 4);
	const uint32_t escape = u32_at(rules + 8);
	const uint32_t cap    = u32_at(rules + 12);

	*took = 0u;
	for (uint32_t d = 0u; d < alts; d++) {
		const uint32_t wide = rules[(size_t)d * stride + 16];

		if (wide == 0u || wide > DELIMITER_MAX) {
			return SITU_WALK_MALFORMED;
		}
	}
	if (at > len) {
		return SITU_WALK_BOUNDS;
	}

	/* `max` bounds the search, not just the member: a delimiter that never
	 * arrives must stop being looked for somewhere the schema chose. */
	uint32_t limit = len - at;
	if (cap != SITU_WALK_NONE && cap < limit) {
		limit = cap;
	}

	int      quoted = 0;
	uint32_t i      = 0u;
	while (i < limit) {
		const uint8_t byte = message[at + i];
		uint32_t      best = 0u;
		uint32_t      d;

		if (escape != SITU_WALK_NONE && byte == (uint8_t)escape) {
			i += 2u;	/* the next byte is content, whatever it is */
			continue;
		}
		if (quote != SITU_WALK_NONE && byte == (uint8_t)quote) {
			quoted = !quoted;
			i += 1u;
			continue;
		}
		/* The longest alternative that matches here, which is the same
		 * tie-break `situ_scan_any` makes and for the same reason: `"\r"`
		 * and `"\r\n"` can match in one place, and taking the shorter
		 * leaves the newline as the next member's first byte. */
		for (d = 0u; !quoted && d < alts; d++) {
			const uint8_t *row  = rules + (size_t)d * stride;
			const uint32_t wide = row[16];

			if (wide <= best || i + wide > limit) {
				continue;
			}
			if (delimiter_at(message + at + i, row + 18, wide)) {
				best = wide;
			}
		}
		if (best != 0u) {
			*content    = i;
			*terminated = 1;
			*took       = best;
			return SITU_WALK_OK;
		}
		i += 1u;
	}

	/* Truncated, and that is not a refusal: the member reached as far as the
	 * cap or the buffer allowed, and the member after it starts there. */
	*content    = limit;
	*terminated = 0;
	return SITU_WALK_OK;
}

/* -- text numbers -------------------------------------------------------- */

/* A `number` (26.1983): digits of base 256, the high one first or the low
 * one, and no bytes at all are 0. */
#define RADIX_BYTES_HIGH 1u
#define RADIX_BYTES_LOW  17u

static uint8_t byte_from_top(const uint8_t *data, uint32_t len,
                             uint32_t radix, uint32_t i)
{
	return data[radix == RADIX_BYTES_LOW ? len - 1u - i : i];
}

/* Refuses what 64 bits do not hold, a signed one as its two's complement. */
static situ_walk_err parse_bytes(const uint8_t *data, uint32_t len,
                                 uint32_t radix, int is_signed, uint64_t *out)
{
	uint64_t value = 0u;

	if (is_signed && len > 0u && byte_from_top(data, len, radix, 0u) >= 0x80u) {
		value = 0xffffffffffffffffu;
	}
	for (uint32_t i = 0u; i < len; i++) {
		const uint64_t lost = is_signed ? value >> 55 : value >> 56;

		if (lost != 0u && !(is_signed && lost == 0x1ffu)) {
			return SITU_WALK_CONSTRAINT;
		}
		value = (value << 8) | byte_from_top(data, len, radix, i);
	}
	*out = value;
	return SITU_WALK_OK;
}

/* The digits of a text number, in the member's own terms: `situ_parse_uint`
 * without the declared domain, because that is a `validate` question and this
 * answers what the field holds. Refuses on overflow of `uint64_t` rather than
 * wrapping -- the Python walker has arbitrary precision and no schema here
 * writes a number that needs it, so the two agree for every digit count the
 * tree contains and this says where they would stop. */
static situ_walk_err parse_digits(const uint8_t *data, uint32_t len,
                                  uint32_t radix, int is_signed, uint64_t *out)
{
	uint64_t value    = 0u;
	int      negative = 0;

	if (radix == RADIX_BYTES_HIGH || radix == RADIX_BYTES_LOW) {
		return parse_bytes(data, len, radix, is_signed, out);
	}
	if (len == 0u || radix < 2u || radix > 16u) {
		return SITU_WALK_CONSTRAINT;	/* no digits is not the number zero */
	}

	/* One leading `-` and then digits, which is the whole of the grammar for
	 * a signed text number: no `+`, because two spellings of a positive
	 * number is one too many for a byte-exact layout, and no `-0` below,
	 * because that is a second spelling of zero. `situ_parse_int` refuses
	 * both and this walker exists to disagree with it when it is wrong, not
	 * when it is right. */
	if (is_signed && data[0] == (uint8_t)'-') {
		data += 1;
		len  -= 1u;
		negative = 1;
		if (len == 0u) {
			return SITU_WALK_CONSTRAINT;	/* a sign with no digits after it */
		}
	}

	for (uint32_t i = 0u; i < len; i++) {
		const uint8_t byte = data[i];
		uint32_t      digit;

		if (byte >= (uint8_t)'0' && byte <= (uint8_t)'9') {
			digit = (uint32_t)(byte - (uint8_t)'0');
		} else if (byte >= (uint8_t)'a' && byte <= (uint8_t)'f') {
			digit = (uint32_t)(byte - (uint8_t)'a') + 10u;
		} else if (byte >= (uint8_t)'A' && byte <= (uint8_t)'F') {
			digit = (uint32_t)(byte - (uint8_t)'A') + 10u;
		} else {
			return SITU_WALK_CONSTRAINT;
		}

		if (digit >= radix) {
			return SITU_WALK_CONSTRAINT;
		}
		/* Before it happens, not after: a result that got smaller is a wrap
		 * rather than a detection. */
		if (value > (0xffffffffffffffffu - digit) / radix) {
			return SITU_WALK_CONSTRAINT;
		}
		value = value * radix + digit;
	}

	if (negative) {
		if (value == 0u) {
			return SITU_WALK_CONSTRAINT;	/* zero written twice */
		}
		/* The walker's convention for a signed value: the two's-complement
		 * bit pattern, sign-extended through the `uint64_t`, exactly as a
		 * fixed-width signed read comes back. */
		value = (uint64_t)0 - value;
	}

	*out = value;
	return SITU_WALK_OK;
}

/* A `scaled` text number's significand: `walk.parse_scaled_digits`, and the
 * scale goes unused here because `validate` holds the significand to the
 * bound. Until 26.901 this walker ran `parse_digits` over `-1.5e3` and refused
 * what the five others accept. The integer overflows where Python's cannot,
 * and either way the answer is CONSTRAINT: past `uint64_t` is past any row. */
static situ_walk_err parse_scaled(const uint8_t *data, uint32_t len,
                                  int is_signed, uint64_t *out)
{
	uint64_t magnitude = 0u;
	int64_t  fraction  = 0;
	int64_t  exponent  = 0;
	uint32_t at        = 0u;
	int      negative  = 0;

	if (len != 0u && data[0] == (uint8_t)'-') {
		negative = 1;
		at       = 1u;
	}
	for (int point = 0; point < 2; point++) {
		const uint32_t first = at;

		while (at < len && data[at] >= (uint8_t)'0'
		       && data[at] <= (uint8_t)'9') {
			const uint32_t digit = (uint32_t)(data[at] - (uint8_t)'0');

			if (magnitude > (0xffffffffffffffffu - digit) / 10u) {
				return SITU_WALK_CONSTRAINT;
			}
			magnitude = magnitude * 10u + digit;
			fraction += point;
			at += 1u;
		}
		if (at == first) {
			return SITU_WALK_CONSTRAINT;	/* no digits, or none after a point */
		}
		if (point != 0 || at >= len || data[at] != (uint8_t)'.') {
			break;
		}
		at += 1u;
	}

	if (at < len && (data[at] == (uint8_t)'e' || data[at] == (uint8_t)'E')) {
		int down = 0;

		at += 1u;
		if (at < len && (data[at] == (uint8_t)'+' || data[at] == (uint8_t)'-')) {
			down = data[at] == (uint8_t)'-';
			at  += 1u;
		}
		const uint32_t first = at;

		while (at < len && data[at] >= (uint8_t)'0'
		       && data[at] <= (uint8_t)'9') {
			if (exponent > 1000000000) {
				return SITU_WALK_CONSTRAINT;
			}
			exponent = exponent * 10 + (int64_t)(data[at] - (uint8_t)'0');
			at += 1u;
		}
		if (at == first) {
			return SITU_WALK_CONSTRAINT;
		}
		if (down) {
			exponent = -exponent;
		}
	}
	if (at != len) {
		return SITU_WALK_CONSTRAINT;
	}
	if (exponent - fraction < -0x80000000ll
	    || exponent - fraction > 0x7fffffffll) {
		return SITU_WALK_CONSTRAINT;
	}
	if (negative && !is_signed && magnitude != 0u) {
		return SITU_WALK_CONSTRAINT;
	}
	*out = negative ? (uint64_t)0 - magnitude : magnitude;
	return SITU_WALK_OK;
}

/* -- varints ------------------------------------------------------------ */

#define VARINT_MINIMAL 0x01u
#define VARINT_BIG     0x02u

/* A marked integer's table: a first byte below `direct` is the value, and
 * marker `first + i` says `widths[i]` bytes hold it. The image says which by a
 * code where a last group's bits would be. `ast.MARKED` says what each is. */
typedef struct marked_form {
	uint8_t direct;
	uint8_t first;
	uint8_t count;
	uint8_t big;
	uint8_t mask;
	uint8_t widths[8];
} marked_form;

static const marked_form *marked_of(uint32_t code)
{
	static const marked_form forms[] = {
		{ 0x80u, 0x81u, 8u, 1u, 0xFFu, { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u } },
		{ 0xFDu, 0xFDu, 3u, 0u, 0xFFu, { 2u, 4u, 8u, 0u, 0u, 0u, 0u, 0u } },
		{ 0xFBu, 0xFCu, 3u, 0u, 0xFFu, { 2u, 3u, 8u, 0u, 0u, 0u, 0u, 0u } },
		{ 24u, 24u, 4u, 1u, 0x1Fu, { 1u, 2u, 4u, 8u, 0u, 0u, 0u, 0u } },
	};
	/* WebSocket's, at 227: past the lebprefix codes. */
	static const marked_form websocket = {
		126u, 126u, 2u, 1u, 0x7Fu, { 2u, 8u, 0u, 0u, 0u, 0u, 0u, 0u }
	};

	if (code == 227u) {
		return &websocket;
	}
	return code >= 200u && code <= 203u ? &forms[code - 200u] : NULL;
}

/* The image's code for a BER tag number, and the base of HPACK's: the code
 * less this is its prefix. */
#define VARINT_BERTAG 204u
#define VARINT_HPACK  210u

/* The rest of the image's codes (26.925). `VARINT_LEBPREFIX` is a base like
 * HPACK's. */
#define VARINT_SLEB128      205u
#define VARINT_EBML         206u
#define VARINT_EBML_ID      207u
#define VARINT_UTF8         208u
#define VARINT_BIJECTIVE128 209u
#define VARINT_LEBPREFIX    220u

/* This and its `max_bits`, 8 to 32: the number may be longer than the image's
 * byte for the longest can say (26.2115). */
#define VARINT_LACING       220u

/* How many bits a `lacing` number may have, 0 if it is not one. */
static uint32_t lacing_of(uint32_t code)
{
	return code >= VARINT_LACING + 8u && code <= VARINT_LACING + 32u
	       ? code - VARINT_LACING : 0u;
}

/* How many bits of a shared first byte a `lebprefix` number has, 0 if not. */
static uint32_t lebprefix_of(uint32_t code)
{
	return code > VARINT_LEBPREFIX && code <= VARINT_LEBPREFIX + 6u
	       ? code - VARINT_LEBPREFIX : 0u;
}

/* Whether a number is of a form whose first bytes say how it ends. */
static int own_form_is(uint32_t code)
{
	return (code >= VARINT_SLEB128 && code <= VARINT_BIJECTIVE128)
	       || lebprefix_of(code) != 0u || lacing_of(code) != 0u;
}

/* The fewest bytes of such a number. A signed one is its zigzag form. */
static uint32_t own_form_length(uint64_t value, uint32_t code)
{
	const uint32_t prefix = lebprefix_of(code);
	uint32_t n = 1u;

	if (prefix != 0u) {
		for (uint64_t rest = value >> prefix; rest != 0u; rest >>= 7) {
			n++;
		}
	} else if (lacing_of(code) != 0u) {
		n = (uint32_t)(value / 0xFFu) + 1u;
	} else if (code == VARINT_SLEB128) {
		for (uint64_t rest = value >> 1; rest >= 0x40u; rest >>= 7) {
			n++;
		}
	} else if (code == VARINT_EBML) {
		while (n < 8u && value >= ((uint64_t)1 << (7u * n)) - 1u) {
			n++;
		}
	} else if (code == VARINT_EBML_ID) {
		while (n < 8u && (value >> (8u * n)) != 0u) {
			n++;
		}
	} else if (code == VARINT_UTF8) {
		if (value >= 0x80u) {
			n = 2u;
			while (n < 7u && value >= ((uint64_t)1 << (5u * n + 1u))) {
				n++;
			}
		}
	} else {
		while (value >= 0x80u) {
			value = (value >> 7) - 1u;
			n++;
		}
	}
	return n;
}

/* Read such a number from `avail` bytes, which the caller has held to the
 * form's longest. */
static situ_walk_err own_form_read(const uint8_t *bytes, uint32_t avail,
        uint32_t code, uint32_t *consumed, uint64_t *value)
{
	const uint32_t prefix = lebprefix_of(code);
	uint64_t held = 0u;

	if (avail == 0u) {
		return SITU_WALK_BOUNDS;
	}
	if (lacing_of(code) != 0u) {
		for (uint32_t i = 0u; i < avail; i++) {
			held += bytes[i];
			if ((held >> lacing_of(code)) != 0u) {
				return SITU_WALK_BOUNDS;
			}
			if (bytes[i] != 0xFFu) {
				*consumed = i + 1u;
				*value    = held;
				return SITU_WALK_OK;
			}
		}
		return SITU_WALK_BOUNDS;
	}
	if (code == VARINT_EBML || code == VARINT_EBML_ID) {
		uint32_t size = 1u;

		while (size <= 8u && (bytes[0] & (0x80u >> (size - 1u))) == 0u) {
			size++;
		}
		if (size > 8u || size > avail) {
			return SITU_WALK_BOUNDS;
		}
		held = code == VARINT_EBML ? bytes[0] & (0xFFu >> size) : bytes[0];
		for (uint32_t i = 1u; i < size; i++) {
			held = (held << 8) | bytes[i];
		}
		*consumed = size;
		*value    = held;
		return SITU_WALK_OK;
	}
	if (code == VARINT_UTF8) {
		uint32_t size = 0u;

		if (bytes[0] < 0x80u) {
			*consumed = 1u;
			*value    = bytes[0];
			return SITU_WALK_OK;
		}
		while (size < 8u && (bytes[0] & (0x80u >> size)) != 0u) {
			size++;
		}
		if (size < 2u || size > 7u || size > avail) {
			return SITU_WALK_BOUNDS;
		}
		held = bytes[0] & (0x7Fu >> size);
		for (uint32_t i = 1u; i < size; i++) {
			if ((bytes[i] & 0xC0u) != 0x80u) {
				return SITU_WALK_BOUNDS;
			}
			held = (held << 6) | (bytes[i] & 0x3Fu);
		}
		*consumed = size;
		*value    = held;
		return SITU_WALK_OK;
	}
	for (uint32_t i = 0u; i < avail; i++) {
		const uint64_t group = bytes[i] & 0x7Fu;
		const int last = (bytes[i] & 0x80u) == 0u;

		if (code == VARINT_SLEB128) {
			const uint32_t shift = 7u * i;

			if (shift >= 64u
			    || (shift == 63u && group != 0u && group != 0x7Fu)) {
				return SITU_WALK_BOUNDS;
			}
			held |= group << shift;
			if (last) {
				if (shift + 7u < 64u && (bytes[i] & 0x40u) != 0u) {
					held |= UINT64_MAX << (shift + 7u);
				}
				*consumed = i + 1u;
				*value    = (held << 1) ^ ((held >> 63) != 0u
				                           ? UINT64_MAX : 0u);
				return SITU_WALK_OK;
			}
		} else if (code == VARINT_BIJECTIVE128) {
			if (i != 0u) {
				if (held == UINT64_MAX || ((held + 1u) >> 57) != 0u) {
					return SITU_WALK_BOUNDS;
				}
				held += 1u;
			}
			held = (held << 7) | group;
		} else if (i == 0u) {
			held = bytes[0] & ((1u << prefix) - 1u);
		} else {
			const uint32_t shift = prefix + 7u * (i - 1u);

			if (shift < 64u && ((group << shift) >> shift) == group) {
				held |= group << shift;
			} else if (group != 0u) {
				return SITU_WALK_BOUNDS;
			}
		}
		if (last) {
			*consumed = i + 1u;
			*value    = held;
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_BOUNDS;
}

/* How many bits of its first byte a prefixed integer has, 0 if it is not one. */
static uint32_t prefix_of(uint32_t code)
{
	if (code == VARINT_BERTAG) {
		return 5u;
	}
	return code > VARINT_HPACK && code <= VARINT_HPACK + 8u
	       ? code - VARINT_HPACK : 0u;
}
/* The TRANSFORM, which the image had no bit for until 26.687 -- so this
 * walker answered a `svar`'s raw groups where four backends answer the
 * decoded value, reading -1 as 1 and 1 as -2. Bit 1 existed and nobody
 * read it, so a padded encoding was taken where four backends refuse it.
 * Neither was exercised: the corpus declared one varint type and it has
 * no transform, so both differentials passed over a certain divergence. */
#define VARINT_ZIGZAG  0x04u

static void varint_transform(const uint8_t *rules, uint64_t *value);

static situ_walk_err varint_admissible(const uint8_t *rules,
                                       uint32_t consumed, uint64_t raw);

static const uint8_t *varint_rules(const situ_walk_image *image,
                                   uint32_t index)
{
	return table_row(image->varints, image->varint_count,
	                 image->varint_stride, index);
}

static situ_walk_err decode_varint(const uint8_t *message, uint32_t len,
                                   uint32_t at, uint32_t max_bytes,
                                   uint32_t terminal_bits, int big,
                                   uint32_t *consumed, uint64_t *value);

/* `tag_flags` and `len_flags` bit 0: a fixed-width scalar rather than a
 * varint, which is what `tag_type = u8` and `prefixed(u8)` are. The image
 * said `(10, 7, 0)` for both until 26.664, so this walker read a one-byte
 * tag as a ten-byte leb128 and a tag at or above 0x80 consumed the byte
 * after it. */
#define TLV_FIXED_WIDTH 1u
/* Bit 2: `native`, the host's order. Bit 3: the message's endian marker.
 * Both declined for more than one byte, as a member's whole-byte read is:
 * the capture does not record which machine wrote it, and this build does
 * not resolve a marker (26.863, 26.864). */
#define TLV_UNORDERED (4u | 8u)

/* Bit 4: a `minimal` varint, one spelling to a number (26.1572). */
#define TLV_MINIMAL 16u

/* Whether a tag or a length read in `used` bytes is in its one spelling,
 * where `flags` says its varint has one. */
static int number_spelled(uint32_t max_bytes, uint32_t terminal_bits,
                          uint8_t flags, uint32_t used, uint64_t value)
{
	uint8_t rules[12] = {0};

	if ((flags & TLV_MINIMAL) == 0u) {
		return 1;
	}
	rules[8]  = (uint8_t)max_bytes;
	rules[9]  = (uint8_t)terminal_bits;
	rules[10] = (uint8_t)(VARINT_MINIMAL | (flags & VARINT_BIG));
	return varint_admissible(rules, used, value) == SITU_WALK_OK;
}

/* A tag or a length, as the image says it is encoded. */
static situ_walk_err decode_number(const uint8_t *message, uint32_t len,
                                   uint32_t at, uint32_t max_bytes,
                                   uint32_t terminal_bits, int big,
                                   int fixed,
                                   uint32_t *consumed, uint64_t *value)
{
	if (!fixed) {
		return decode_varint(message, len, at, max_bytes, terminal_bits,
		                     big, consumed, value);
	}

	if (max_bytes == 0u || max_bytes > 8u || len - at < max_bytes) {
		return SITU_WALK_BOUNDS;
	}

	uint64_t held = 0u;
	for (uint32_t i = 0u; i < max_bytes; i++) {
		const uint32_t shift = big ? (max_bytes - 1u - i) : i;
		held |= (uint64_t)message[at + i] << (shift * 8u);
	}

	*consumed = max_bytes;
	*value    = held;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_varint(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t index, uint32_t at,
                               uint32_t *consumed, uint64_t *value)
{
	const uint8_t *rules = varint_rules(image, index);
	if (rules == NULL) {
		return SITU_WALK_UNSUPPORTED;
	}

	{
		const situ_walk_err err = decode_varint(message, len, at,
		                rules[8], rules[9],
		                (rules[10] & VARINT_BIG) != 0, consumed,
		                value);

		if (err != SITU_WALK_OK) {
			return err;
		}
		/* The TRANSFORM only. `minimal` is the getter's refusal and this
		 * function serves the WIDTH path too -- `content_bits_deep` asks
		 * it how many bytes the member occupies and would propagate a
		 * refusal, placing every later member wrongly. The four backends
		 * draw the same line: `_len` answers the encoded length whatever
		 * its minimality, and only `_get` refuses. */
		varint_transform(rules, value);
		return SITU_WALK_OK;
	}
}

/* What a varint's groups MEAN, which `decode_varint` cannot know.
 *
 * `transform = zigzag` makes the accumulator a signed number, and the
 * image carried no bit for it until 26.687 -- so this walker answered the
 * raw groups where four backends apply the transform, reading -1 as 1.
 *
 * Applied here rather than inside `decode_varint`, which also reads a
 * `tlv` region's tag and length: those are the region's grammar and carry
 * no member to ask.
 */
static void varint_transform(const uint8_t *rules, uint64_t *value)
{
	if ((rules[10] & VARINT_ZIGZAG) != 0u) {
		/* The walker's convention for a signed value: the two's-complement
		 * bit pattern through the `uint64_t`, as a fixed-width signed read
		 * comes back. */
		*value = ((*value) >> 1) ^ (uint64_t)(-(int64_t)((*value) & 1u));
	}
}

/* Refuse a padded encoding where the varint declares `minimal`.
 *
 * The getter's refusal, and `validate`'s (26.1572); `_len` answers the
 * encoded length whatever its minimality. So this is asked there and never by
 * `situ_walk_varint`, which the width path shares.
 */
static situ_walk_err varint_admissible(const uint8_t *rules,
                                       uint32_t consumed, uint64_t raw)
{
	uint32_t least = 1u;

	if ((rules[10] & VARINT_MINIMAL) == 0u) {
		return SITU_WALK_OK;
	}
	if ((rules[10] & VARINT_BIG) != 0u && rules[9] == 0u) {
		least = raw < (1u << 6) ? 1u : raw < (1u << 14) ? 2u
		      : raw < (1u << 30) ? 4u : 8u;
		return consumed == least ? SITU_WALK_OK : SITU_WALK_CONSTRAINT;
	}
	if ((rules[10] & VARINT_BIG) != 0u && own_form_is(rules[9])) {
		return consumed == own_form_length(raw, rules[9])
		       ? SITU_WALK_OK : SITU_WALK_CONSTRAINT;
	}
	const uint32_t prefix = (rules[10] & VARINT_BIG) != 0u
	                        ? prefix_of(rules[9]) : 0u;
	if (prefix != 0u) {
		const uint32_t mask = (1u << prefix) - 1u;
		if (raw >= mask) {
			uint64_t rest = rules[9] == VARINT_BERTAG ? raw : raw - mask;
			do {
				least++;
				rest >>= 7;
			} while (rest != 0u);
		}
		return consumed == least ? SITU_WALK_OK : SITU_WALK_CONSTRAINT;
	}
	const marked_form *form = (rules[10] & VARINT_BIG) != 0u
	                          ? marked_of(rules[9]) : NULL;
	if (form != NULL) {
		if (raw >= form->direct) {
			for (uint32_t i = 0u; i < form->count; i++) {
				least = form->widths[i] + 1u;
				if (form->widths[i] >= 8u
				    || raw < ((uint64_t)1 << (8u * form->widths[i]))) {
					break;
				}
			}
		}
		return consumed == least ? SITU_WALK_OK : SITU_WALK_CONSTRAINT;
	}
	while (raw >= 0x80u) {
		raw >>= 7;
		least++;
	}
	/* `situ_varint_be_len`'s own clamp, copied rather than re-derived: the
	 * whole-byte terminal form encodes one more value per length than the
	 * grouped one, so a value needing every grouped byte fits in the
	 * terminal byte instead. */
	if ((rules[10] & VARINT_BIG) != 0u && rules[9] == 8u
	    && least > rules[8]) {
		least = rules[8];
	}
	return consumed == least ? SITU_WALK_OK : SITU_WALK_CONSTRAINT;
}

/* One element of a run of varints, by index.
 *
 * `situ_walk_element` multiplies by `element_bits`, which a varint run has
 * none of: an element's offset is the sum of the lengths before it, so
 * reaching index `i` is a walk of `i` decodes. That is the documented cost
 * of the construct's Sequential access, not a shortcut nobody declared.
 *
 * Without this the element reader answered UNSUPPORTED for `uvar v[n]`:
 * the walk could say how far the run reached and not what was in it, while
 * all four backends emit an `_at` (26.683).
 */
static situ_walk_err varint_run_element(const situ_walk_image *image,
                                        const uint8_t *message, uint32_t len,
                                        uint32_t shape, uint32_t index,
                                        uint32_t element, uint64_t *out)
{
	uint32_t at    = 0u;
	uint32_t count = 0u;
	uint32_t seen;
	situ_walk_err err = situ_walk_count(image, message, len, shape, index,
	                                    &count);

	if (err != SITU_WALK_OK) {
		return err;
	}
	if (element >= count) {
		return SITU_WALK_BOUNDS;
	}
	err = situ_walk_offset_bits(image, message, len, shape, index, &at);
	if (err != SITU_WALK_OK) {
		return err;
	}
	at /= 8u;

	for (seen = 0u; seen < count; seen++) {
		uint32_t consumed = 0u;
		uint64_t value    = 0u;

		if (at >= len) {
			break;
		}
		err = situ_walk_varint(image, message, len, index, at, &consumed,
		                       &value);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (seen == element) {
			*out = value;
			return SITU_WALK_OK;
		}
		at += consumed;
	}
	return SITU_WALK_BOUNDS;
}

/* `situ_walk_varint`'s loop, over parameters rather than a placement.
 *
 * Split out for a `tlv` region, whose tag and length varints belong to no
 * placement: they are the region's grammar rather than members of it, so
 * there is nothing to look `varint_rules` up by. `walk.py` is split the
 * same way and for the same reason -- the arithmetic is one copy per
 * language and this keeps it that. */
static situ_walk_err decode_varint(const uint8_t *message, uint32_t len,
                                   uint32_t at, uint32_t max_bytes,
                                   uint32_t terminal_bits, int big,
                                   uint32_t *consumed, uint64_t *value)
{
	if (at > len) {
		return SITU_WALK_BOUNDS;
	}
	uint32_t avail = len - at;
	if (avail > max_bytes && !(big && lacing_of(terminal_bits) != 0u)) {
		avail = max_bytes;
	}

	/* `quic`, which the image says as big with no terminal bits: the first
	 * byte's top two bits are the length and there are no groups. */
	if (big && terminal_bits == 0u) {
		if (avail == 0u || (1u << (message[at] >> 6)) > avail) {
			return SITU_WALK_BOUNDS;
		}
		const uint32_t size = 1u << (message[at] >> 6);
		uint64_t held = message[at] & 0x3fu;
		for (uint32_t i = 1u; i < size; i++) {
			held = (held << 8) | message[at + i];
		}
		*consumed = size;
		*value    = held;
		return SITU_WALK_OK;
	}

	/* A marked integer, which the image says as big with a form's code where
	 * a last group's bits would be (26.921). */
	const marked_form *form = big ? marked_of(terminal_bits) : NULL;
	if (form != NULL) {
		if (avail == 0u) {
			return SITU_WALK_BOUNDS;
		}
		const uint8_t lead = message[at] & form->mask;
		if (lead < form->direct) {
			*consumed = 1u;
			*value    = lead;
			return SITU_WALK_OK;
		}
		if (lead < form->first || lead - form->first >= form->count
		    || form->widths[lead - form->first] + 1u > avail) {
			return SITU_WALK_BOUNDS;
		}
		const uint32_t size = form->widths[lead - form->first];
		uint64_t held = 0u;
		for (uint32_t i = 0u; i < size; i++) {
			const uint32_t shift = form->big ? size - 1u - i : i;
			held |= (uint64_t)message[at + 1u + i] << (shift * 8u);
		}
		*consumed = size + 1u;
		*value    = held;
		return SITU_WALK_OK;
	}

	/* An integer in the low bits of a byte (26.922): all of them set says
	 * groups follow, and HPACK's add to the prefix where a tag number's do
	 * not. */
	if (big && own_form_is(terminal_bits)) {
		return own_form_read(message + at, avail, terminal_bits, consumed,
		                     value);
	}

	const uint32_t prefix = big ? prefix_of(terminal_bits) : 0u;
	if (prefix != 0u) {
		if (avail == 0u) {
			return SITU_WALK_BOUNDS;
		}
		const uint32_t mask = (1u << prefix) - 1u;
		const int high = terminal_bits == VARINT_BERTAG;
		if ((message[at] & mask) != mask) {
			*consumed = 1u;
			*value    = message[at] & mask;
			return SITU_WALK_OK;
		}
		uint64_t held = 0u;
		for (uint32_t i = 1u; i < avail; i++) {
			const uint8_t byte = message[at + i];
			const uint64_t group = byte & 0x7Fu;
			const uint32_t shift = 7u * (i - 1u);

			if (high) {
				if ((held >> 57) != 0u) {
					return SITU_WALK_BOUNDS;
				}
				held = (held << 7) | group;
			} else if (shift < 64u && ((group << shift) >> shift) == group) {
				held |= group << shift;
			} else if (group != 0u) {
				return SITU_WALK_BOUNDS;
			}
			if ((byte & 0x80u) == 0u) {
				if (!high) {
					if (held > UINT64_MAX - mask) {
						return SITU_WALK_BOUNDS;
					}
					held += mask;
				}
				*consumed = i + 1u;
				*value    = held;
				return SITU_WALK_OK;
			}
		}
		return SITU_WALK_BOUNDS;
	}

	uint64_t acc = 0u;
	for (uint32_t i = 0u; i < avail; i++) {
		const uint8_t byte = message[at + i];

		if (big) {
			/* The last permitted byte has no continuation bit to spare, so
			 * it is read whole and ends the value. */
			if (terminal_bits == 8u && i + 1u == max_bytes) {
				*consumed = i + 1u;
				*value    = (acc << 8) | byte;
				return SITU_WALK_OK;
			}
			acc = (acc << 7) | (uint64_t)(byte & 0x7fu);
		} else if (i * 7u < 64u) {
			acc |= (uint64_t)(byte & 0x7fu) << (i * 7u);
		}

		if ((byte & 0x80u) == 0u) {
			*consumed = i + 1u;
			*value    = acc;
			return SITU_WALK_OK;
		}
	}

	return SITU_WALK_BOUNDS;	/* the buffer ends mid-varint */
}

/* `image_endian`: 1 big, 2 little. */
#define ENDIAN_BIG    1u
#define ENDIAN_LITTLE 2u

/* `BIT_ORDER` in the packer: 0 where the schema states none, 1 msb-first,
 * 2 lsb-first. Only the last needs naming, msb-first being what an unstated
 * order means. */
#define BIT_ORDER_LSB 2u

/* Named in the header now, a caller needing the signedness to print a value
 * at all. Kept as the short spellings this file already reads by. */
#define FLAG_OFFSET_KNOWN SITU_WALK_OFFSET_KNOWN
#define FLAG_SIGNED       SITU_WALK_SIGNED
/* `flags` bit 5: `pack.MARKER_GOVERNED`, a member a marker orders. */
#define FLAG_MARKER_GOVERNED 0x20u

/* The load callback for a size expression: a field of this same message,
 * read at whatever offset the chain has reached.
 *
 * It carries the depth because it is one of the ways the measurement
 * descends: an expression names a field, reading that field may sum the
 * members before it, and one of those may be a run whose elements are
 * structs. A callback that started the count again would be a hole in the
 * bound rather than a bound. */
typedef struct {
	const situ_walk_image *image;
	const uint8_t         *message;
	uint32_t               len;
	uint32_t               shape;
	uint32_t               depth;
} walk_ctx;

/* The same for an argument of a run's element, which may read its index. */
typedef struct {
	walk_ctx walk;
	uint32_t nth;
} element_ctx;

static situ_walk_err ctx_load(void *raw, situ_walk_ask what, uint32_t index,
                              int32_t base, int64_t *out);
static situ_walk_err length_load(void *raw, situ_walk_ask what, uint32_t index,
                                 int32_t base, int64_t *out);

static situ_walk_err element_load(void *raw, situ_walk_ask what,
                                  uint32_t index, int32_t base, int64_t *out)
{
	element_ctx *ctx = (element_ctx *)raw;

	if (what == SITU_WALK_ASK_INDEX && ctx->nth != SITU_WALK_NONE) {
		*out = (int64_t)ctx->nth;
		return SITU_WALK_OK;
	}
	return ctx_load(&ctx->walk, what, index, base, out);
}

/* What a struct's first members measured, for the one frame this says.
 *
 * A fixed number, because the walker allocates nothing and this sits on the
 * stack of every level of a recursive walk. A member past it is measured
 * each time it is asked for, which is what a recursive struct of more than
 * this many members costs. */
#define WALK_SIZES_MAX 32u

typedef struct situ_walk_sizes {
	const uint8_t *message;
	uint32_t       len;
	uint32_t       shape;
	uint32_t       first;
	uint32_t       known;		/* a bit for each of `bits` that is set */
	uint32_t       bits[WALK_SIZES_MAX];
} walk_sizes;

/* Give the binding about to measure `shape` somewhere to keep its members.
 * Only a struct that names itself, because that is the one a second
 * measurement doubles, and this is on the path of every element of a run. */
static void hold_sizes(situ_walk_image *bound, walk_sizes *sizes,
                       uint32_t shape)
{
	uint32_t i;

	for (i = 0u; i < bound->depth_count; i++) {
		if (u32_at(bound->depths + (size_t)i * bound->depth_stride) == shape) {
			sizes->message = NULL;
			bound->sizes   = sizes;
			return;
		}
	}
}

static situ_walk_err read_deep(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index,
                               uint32_t depth, uint64_t *out);

static situ_walk_err run_word(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t selects,
                              uint64_t *value, int *run);
static const uint8_t *region_row(const situ_walk_image *image, uint32_t index);
static int behind_codec_output(const situ_walk_image *image, uint32_t first,
                               uint32_t index);
static uint32_t spanned(const situ_walk_image *image, uint32_t index,
                        const situ_walk_placement *held, uint32_t wide);
static int size_code_is_bytes(const situ_walk_image *image, uint32_t code_at);

static uint32_t count_most(const situ_walk_image *image, uint32_t code_at);

static situ_walk_err offset_bits_deep(const situ_walk_image *image,
                                      const uint8_t *message, uint32_t len,
                                      uint32_t shape, uint32_t index,
                                      uint32_t depth, uint32_t *out);

static situ_walk_err chain_bits_deep(const situ_walk_image *image,
                                     const uint8_t *message, uint32_t len,
                                     uint32_t shape, uint32_t index,
                                     uint32_t depth, uint32_t *out);

static situ_walk_err content_bits_deep(const situ_walk_image *image,
                                       const uint8_t *message, uint32_t len,
                                       uint32_t shape, uint32_t index,
                                       uint32_t depth, uint32_t *out);

static situ_walk_err read_at(const uint8_t *message, uint32_t len,
                             const situ_walk_placement *held,
                             uint32_t start_bits, uint32_t width_bits,
                             uint64_t *out);

static const uint8_t *check_rows(const situ_walk_image *image, uint32_t index,
                                 uint32_t *count);

/* Whether a text number's parsed value lies outside the ceiling its digits
 * row carries -- `CHECK_DIGITS_VALID`, 9, which is defined with the other
 * checks further down -- or below a signed one's floor (26.1079). */
static int digits_out_of_domain(const situ_walk_image *image, uint32_t index,
                                const situ_walk_placement *held,
                                uint64_t value)
{
	uint32_t       rows   = 0u;
	const uint8_t *checks = check_rows(image, index, &rows);

	for (uint32_t c = 0u; checks != NULL && c < rows; c++) {
		const uint8_t *row = checks + c * image->constraint_stride;

		if (row[12] != 9u) {
			continue;
		}
		const int64_t want = i64_at(row + 4);
		if ((held->flags & FLAG_SIGNED) != 0u) {
			return (int64_t)value > want || (int64_t)value < -want - 1;
		}
		return value > (uint64_t)want;
	}
	return 0;
}

static situ_walk_err ctx_load(void *raw, situ_walk_ask what, uint32_t index,
                              int32_t base, int64_t *out);

/* Whether `data` is a word of the grammar at `at` (26.1473); -1 where the
 * image's table is malformed. Defined with the checks that use it. */
static int grammar_accepts(const situ_walk_image *image, int64_t at,
                           const uint8_t *data, uint32_t len);

/* A rule over a run's elements, tallied as the run is walked (26.1170):
 * `any`, `all` and `count` count the elements whose body holds; `unique`
 * keeps each key's place and length and notes a repeat. */
typedef struct {
	uint32_t kind;		/* 0 any, 1 all, 2 count, 3 unique, 8 after */
	uint32_t body;
	uint32_t key;
	uint32_t hits;
	uint32_t n;
	int      repeated;
	uint32_t stage;		/* `after`: how many of `key` stages are met */
	int64_t  total;		/* `sum` */
	int      pairs;		/* an element is asked beside the one before */
	uint32_t kept;
	uint32_t key_at[RULE_UNIQUE_MOST];
	uint32_t key_len[RULE_UNIQUE_MOST];	/* UINT32_MAX: a value, below */
	int64_t  key_value[RULE_UNIQUE_MOST];
	/* What the body reads of the enclosing struct, by slot (26.1487). */
	int64_t  outer[RULE_OUTER_MOST];
	uint32_t outers;
	/* Whether a slot's bits are an unsigned number past INT64_MAX. */
	int      past[RULE_OUTER_MOST];
	/* The row of a slot read through an arm of each element (26.1548),
	 * NULL where the slot is one value for them all. */
	const uint8_t *through[RULE_OUTER_MOST];
	/* An element's member read by position that is not there (26.1488):
	 * the body is false for every element. */
	int      absent;
	/* Kind 5, one element's member by position: the arm it is read
	 * through and that arm's variant, or NONE, and what was found. */
	uint32_t arm;
	uint32_t variant;
	int64_t  value;
	int      found;
	int      found_past;
} rule_tally;

/* A program a rule reads one member with, its value kept whole: evaluated,
 * one past INT64_MAX is saturated as a length is, and a `u64` a rule
 * compares is no length (26.1549). `past` says its bits are such a number. */
static situ_walk_err read_whole(const situ_walk_image *image, uint32_t code,
                                walk_ctx *ctx, int64_t *value, int *past);

static situ_walk_err element_member(const situ_walk_image *elements,
                                    const uint8_t *message, uint32_t at,
                                    uint32_t extent, uint32_t element,
                                    uint32_t depth, uint32_t body,
                                    uint32_t variant, uint32_t arm,
                                    int64_t *value, int *past,
                                    int *present);

static situ_walk_err run_elements_walk(const situ_walk_image *image,
                                       const uint8_t *message,
                                       uint32_t len, uint32_t shape,
                                       uint32_t index, uint32_t depth,
                                       uint32_t from, uint32_t named,
                                       situ_walk_err *verdict,
                                       situ_walk_why *why,
                                       rule_tally *tally);

/* `remaining` is ASKED FOR rather than handed over, so a program that never
 * names it never pays for the offset the word is measured from.
 *
 * This is 26.585 ported. `walk.py` passed that offset eagerly, as a value,
 * where every other input to a program is a thunk -- and for a member
 * interior to a region the offset is not answerable against the parent view:
 * the sum walks the parent's members, reaches the region, needs the region's
 * size, and needs this member again. keystore's sealed `plaintext` is the
 * case, and its size program never names `remaining` at all, so the offset
 * was computed for nothing and the recursion was the whole of what it bought.
 *
 * Python was fixed on 2026-10-08 and this walker was not, which is why a
 * zero-byte input took `walk_keystore` to a stack overflow: the two readers
 * are meant to be independent witnesses, and one of them died on a message
 * the other reports.
 *
 * It changes WHEN the offset is taken and not from where, which is what lets
 * the two cases the eager form existed for keep their answers -- sqlite's 44
 * against C's 37 and ipv6ext's 38 against 46. */
typedef situ_walk_err (*walk_remaining_fn)(void *ctx, int64_t *out);

/* What `remaining_from_member` needs to answer the question later. */
typedef struct {
	const situ_walk_image *image;
	const uint8_t         *message;
	uint32_t               len;
	uint32_t               shape;
	uint32_t               index;
	uint32_t               depth;
} walk_from;

static situ_walk_err remaining_from_member(void *raw, int64_t *out);

/* How far into the struct's bytes a member at `at` may reach: `len`, or the
 * end of the variant whose arm it is, where that states its size (26.1900). */
static situ_walk_err arm_limit(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index,
                               uint32_t depth, uint32_t at, uint32_t *end);

/* `situ_walk_scan`, within that. */
static situ_walk_err arm_scan(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t index,
                              uint32_t depth, uint32_t at,
                              uint32_t *content, int *terminated,
                              uint32_t *took);

static situ_walk_err eval_lazy(const situ_walk_image *image, uint32_t at,
                               situ_walk_load load, void *ctx,
                               walk_remaining_fn remaining_of,
                               void *remaining_ctx, int have_tag,
                               uint64_t tag, int64_t *out);
static situ_walk_err eval_parts(const situ_walk_image *image, uint32_t at,
                                situ_walk_load load, void *ctx,
                                walk_remaining_fn remaining_of,
                                void *remaining_ctx, int have_tag,
                                uint64_t tag, const int64_t *parts,
                                uint32_t part_count, int64_t *out, int *past);

/* Whether a run's size program states BYTES rather than a count of
 * elements. Defined with the other run predicates below; declared here
 * because a varint run has to ask it before walking one. */
static int size_code_is_bytes(const situ_walk_image *image,
                              uint32_t code_at);

/* How far a run of varints reaches, in bytes times eight.
 *
 * `uvar v[n]` holds `n` varints of 1 to `max_bytes` each, so its extent is
 * the sum of their own lengths and not the count times anything -- there is
 * no stride to multiply by, which is why `project.md` documents the
 * construct's `access` as Sequential.
 *
 * A run that stops early stops, as the single-element branch does: a
 * truncated element ends the walk and the extent is the bytes actually
 * there, so a short frame is reported by whatever reads the extent rather
 * than refused here. The lax reader again.
 *
 * `whole`, where not NULL, says whether every declared element was there:
 * `counted_run_fits` asks it, because the extent cannot -- a walk that
 * stopped early reaches less, and less always fits (26.735).
 *
 * The bare `uvar v[remaining]` declares no count: the frame says how many
 * BYTES and nothing says how many varints, so the walk goes to the end of
 * the frame and the count is the whole elements it passed. `whole` then
 * says whether it reached the end, the last element not cut short, and
 * `seen` hands the count to `situ_walk_count` (26.742).
 */
static situ_walk_err varint_run_bits(const situ_walk_image *image,
                                     const uint8_t *message, uint32_t len,
                                     uint32_t shape, uint32_t index,
                                     uint32_t depth, uint32_t from,
                                     uint32_t *out, int *whole,
                                     uint32_t *seen)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	uint32_t at = from;
	int64_t  count = 0;
	int64_t  i;

	if (err != SITU_WALK_OK) {
		return err;
	}
	if (held.array_count == SITU_WALK_NONE
	    && size_code_is_bytes(image, held.size_code)) {
		uint32_t passed = 0u;

		while (at < len) {
			uint32_t consumed = 0u;
			uint64_t value    = 0u;

			err = situ_walk_varint(image, message, len, index, at,
			                       &consumed, &value);
			if (err != SITU_WALK_OK) {
				break;
			}
			at     += consumed;
			passed += 1u;
		}
		if (whole != NULL) {
			*whole = at >= len;
		}
		if (seen != NULL) {
			*seen = passed;
		}
		*out = (at - from) * 8u;
		return SITU_WALK_OK;
	}
	if (held.array_count != SITU_WALK_NONE) {
		count = (int64_t)held.array_count;
	} else {
		walk_ctx ctx = {image, message, len, shape, depth};

		err = situ_walk_eval(image, held.size_code, length_load, &ctx,
		                     (int64_t)(len > from ? len - from : 0u),
		                     &count);
		if (err != SITU_WALK_OK) {
			return err;
		}
	}
	if (count < 0) {
		count = 0;
	}

	for (i = 0; i < count; i++) {
		uint32_t consumed = 0u;
		uint64_t value    = 0u;

		if (at >= len) {
			break;
		}
		err = situ_walk_varint(image, message, len, index, at, &consumed,
		                       &value);
		if (err != SITU_WALK_OK) {
			break;
		}
		at += consumed;
	}
	if (whole != NULL) {
		*whole = i >= count;
	}
	if (seen != NULL) {
		*seen = (uint32_t)i;
	}
	*out = (at - from) * 8u;
	return SITU_WALK_OK;
}

/* How deep a measurement may nest before this build refuses.
 *
 * A `while` run's extent is the sum of its elements' extents, and an element
 * is a struct whose members may include another such run. That is mutual
 * recursion -- `size_bits` to the walk to `struct_extent` and back -- bounded
 * in principle by the schema's nesting and in practice by nothing this
 * program controls, since the schema arrives in an image at run time. On a
 * device the stack is the arena's neighbour, so the depth is a number here
 * rather than a property of the input.
 *
 * Eight, and the reason has been re-measured rather than inherited. It was
 * "the deepest nesting in this repository's corpus is three", which stopped
 * being true when `example/json` arrived: one level of JSON braces is three
 * structs, so eight buys under three levels.
 *
 * What decides it is the stack, and that is measurable. Summing the largest
 * frame of every function in the recursion cycle of this file, built `-Os`
 * for x86-64 with `-fstack-usage`: `content_bits_deep` 896, `while_walk` 848,
 * `chain_sum` 224, `read_deep` 192, `struct_extent` 192, `chain_bits_deep`
 * 176, `member_bits` 160, `offset_bits_deep` 96, `size_bits_deep` 64,
 * `situ_walk_eval` 64 -- 2912 bytes for one level in the worst case, and
 * about 2300 on the path a measurement takes, each run holding a binding and
 * what its element's members measured (26.909). `chain_sum_held` adds 592
 * where a level's frame is not a recursive one (26.918). Eight is therefore
 * around 23 KB worst case,
 * which is a real fraction of a small device's stack and is why the number
 * is small.
 *
 * Overridable, because the comment above has always said the arena is this
 * program's and the code did not let a program say so. A host tool reading
 * deep JSON defines it higher; a device with 8 KB of stack leaves it or
 * lowers it. Reaching it is `SITU_WALK_UNSUPPORTED` either way -- refused by
 * name, never guessed at. */
#ifndef WALK_DEPTH_MAX
#define WALK_DEPTH_MAX 8u
#endif

/* The depth the schema declares for `shape`, or WALK_DEPTH_MAX where it
 * declares none.
 *
 * A struct that does not name itself has no row here and keeps the build's
 * own ceiling, which is what bounded every walk before 0054 and is still
 * right for a struct whose nesting is the schema's static shape.
 *
 * Where a row exists, `limit` is what the schema asks a reader to spend --
 * and this build will not spend more than WALK_DEPTH_MAX whatever a schema
 * says, because the arena is this program's and not the schema's. The
 * smaller of the two wins, and reaching it is `SITU_WALK_UNSUPPORTED`
 * rather than a short measurement: a limit folded into an answer produces
 * wrong values indistinguishable from right ones (26.113). */
static uint32_t depth_ceiling(const situ_walk_image *image, uint32_t shape)
{
	uint32_t i;

	for (i = 0u; i < image->depth_count; i++) {
		const uint8_t *row = image->depths + (size_t)i * image->depth_stride;

		if (u32_at(row) == shape) {
			const uint32_t limit = u32_at(row + 8);

			return limit < WALK_DEPTH_MAX ? limit : WALK_DEPTH_MAX;
		}
	}
	return WALK_DEPTH_MAX;
}

static situ_walk_err size_bits_deep(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t depth, uint32_t *out);

static situ_walk_err struct_extent(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t depth,
                                   uint32_t *out);

static uint32_t variant_of_arm(const situ_walk_image *image, uint32_t index);

static situ_walk_err variant_arm(const situ_walk_image *image,
                                 const uint8_t *message, uint32_t len,
                                 uint32_t shape, uint32_t index,
                                 uint32_t depth, uint32_t *out,
                                 int *refused);

static situ_walk_err child_binding(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t index,
                                   uint32_t depth, uint32_t child,
                                   int64_t *values, situ_walk_image *out);

/* See `elements_of`. */
typedef struct {
	const situ_walk_image *image;
	const uint8_t         *message;
	uint32_t               len;
	uint32_t               shape;
	uint32_t               index;
	uint32_t               depth;
	uint32_t               child;
	uint32_t               says;
	int64_t               *values;
} element_run;

static element_run elements_of(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index, uint32_t depth,
                               uint32_t child, int64_t *values);
static situ_walk_err hand_element(const element_run *run, uint32_t nth,
                                  situ_walk_image *elements);
static int element_starts(const element_run *run, uint32_t at);
static int passes_empty(const element_run *run, uint32_t nth);

/* The struct a placement belongs to: the one whose members hold it. */
static situ_walk_err owner_of(const situ_walk_image *image, uint32_t index,
                              uint32_t *shape)
{
	for (uint32_t one = 0u; one < image->struct_count; one++) {
		uint32_t first = 0u;
		uint32_t count = 0u;

		if (situ_walk_members(image, one, &first, &count) == SITU_WALK_OK
		    && index >= first && index - first < count) {
			*shape = one;
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_MALFORMED;
}

/* A struct's least size in bits, or none where the image does not say. */
static uint32_t minimum_bits(const situ_walk_image *image, uint32_t shape)
{
	return image->struct_stride < 20u || shape >= image->struct_count
	       ? SITU_WALK_NONE
	       : u32_at(image->structs + shape * image->struct_stride + 16u);
}

/* Whether `len` bytes hold a struct's minimum. Short of it every backend
 * refuses the view, so a field read out of the stump is no answer
 * (`walk._owner_view`). */
static int holds_minimum(const situ_walk_image *image, uint32_t shape,
                         uint32_t len)
{
	const uint32_t least = minimum_bits(image, shape);

	return least == SITU_WALK_NONE || (uint64_t)len * 8u >= least;
}

static int argument_rows(const situ_walk_image *image, uint32_t index);

/* Whether an arm of the variant at `index` is one struct of type `child`. */
static int arm_may_hold(const situ_walk_image *image, uint32_t index,
                        uint32_t child)
{
	situ_walk_arm arm;

	for (uint32_t which = 0u;
	     situ_walk_arm_at(image, index, which, &arm) == SITU_WALK_OK;
	     which++) {
		situ_walk_placement held;

		if (arm.chosen != SITU_WALK_NONE
		    && situ_walk_placement_at(image, arm.chosen, &held)
		       == SITU_WALK_OK && held.type_struct == child) {
			return 1;
		}
	}
	return 0;
}

/* What this frame's struct hands the one of type `child` `base` bytes in,
 * as `out`, over `values`: `one(k = n) o; u8 x[o.d];`, where `k` counts
 * `d`'s digits (26.1844, `walk._handed_at`). Refused where it takes
 * arguments and is no member of this one, but of a struct between. */
static situ_walk_err handed_at(const walk_ctx *ctx, uint32_t child,
                               uint32_t base, int64_t *values,
                               situ_walk_image *out)
{
	uint32_t      wanted = 0u;
	uint32_t      first  = 0u;
	uint32_t      count  = 0u;
	situ_walk_err err    = parameters_of(ctx->image, child, SITU_WALK_NONE,
	                                     &wanted, NULL);

	*out = *ctx->image;
	if (err != SITU_WALK_OK || wanted == 0u) {
		return err;
	}
	err = situ_walk_members(ctx->image, ctx->shape, &first, &count);
	for (uint32_t i = 0u; err == SITU_WALK_OK && i < count; i++) {
		situ_walk_placement member;
		uint32_t            index = first + i;
		uint32_t            at    = 0u;

		err = situ_walk_placement_at(ctx->image, index, &member);
		/* Or what a variant has there, its chosen arm: `o.h.k` read where
		 * `h` is handed arguments (26.1937). Asked only of one that can
		 * hold it, since a later one's choice may stand behind what is
		 * being sized. */
		if (err == SITU_WALK_OK && arm_may_hold(ctx->image, index, child)) {
			int refused = 0;

			err = variant_arm(ctx->image, ctx->message, ctx->len,
			                  ctx->shape, index, ctx->depth + 1u, &index,
			                  &refused);
			if (err == SITU_WALK_OK && index == SITU_WALK_NONE) {
				continue;
			}
			if (err == SITU_WALK_OK) {
				err = situ_walk_placement_at(ctx->image, index, &member);
			}
		}
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (member.type_struct != child
		    || member.array_count != SITU_WALK_NONE
		    || !argument_rows(ctx->image, index)) {
			continue;
		}
		err = situ_walk_offset_bits(ctx->image, ctx->message, ctx->len,
		                            ctx->shape, index, &at);
		if (err == SITU_WALK_OK && at == base * 8u) {
			return child_binding(ctx->image, ctx->message, ctx->len,
			                     ctx->shape, index, ctx->depth, child,
			                     values, out);
		}
	}
	return err != SITU_WALK_OK ? err : SITU_WALK_UNSUPPORTED;
}

static situ_walk_err ctx_load(void *raw, situ_walk_ask what, uint32_t index,
                              int32_t base, int64_t *out);

/* How many elements of a run add up to `*out`, `body` saying what each adds
 * (26.1979): one more than the frame holds where it ends first, which is
 * refused as any count is that lies. */
static situ_walk_err run_tally(const walk_ctx *ctx, uint32_t index,
                               uint32_t body, int64_t *out)
{
	const int64_t       goal = *out < 0 ? 0 : *out > (int64_t)UINT32_MAX
	                           ? (int64_t)UINT32_MAX : *out;
	situ_walk_placement held;
	int64_t             handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image     elements;
	uint32_t            at    = 0u;
	uint32_t            n     = 0u;
	int64_t             total = 0;
	situ_walk_err       err   = situ_walk_placement_at(ctx->image, index,
	                                                   &held);

	if (err == SITU_WALK_OK && (held.type_struct == SITU_WALK_NONE
	    || held.type_struct >= ctx->image->struct_count)) {
		return SITU_WALK_UNSUPPORTED;
	}
	if (err == SITU_WALK_OK) {
		err = child_binding(ctx->image, ctx->message, ctx->len, ctx->shape,
		                    index, ctx->depth, held.type_struct, handed,
		                    &elements);
	}
	if (err == SITU_WALK_OK) {
		err = offset_bits_deep(ctx->image, ctx->message, ctx->len,
		                       ctx->shape, index, ctx->depth, &at);
	}
	if (err != SITU_WALK_OK) {
		return err;
	}
	at /= 8u;
	const element_run run = elements_of(ctx->image, ctx->message, ctx->len,
	                                    ctx->shape, index, ctx->depth,
	                                    held.type_struct, handed);

	while (at < ctx->len && total < goal) {
		walk_ctx one    = {&elements, ctx->message + at, ctx->len - at,
		                   held.type_struct, ctx->depth + 1u};
		uint32_t extent = 0u;
		int64_t  adds   = 0;

		err = hand_element(&run, n, &elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
		err = struct_extent(&elements, ctx->message + at, ctx->len - at,
		                    held.type_struct, ctx->depth + 1u, &extent);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || extent == 0u || extent > ctx->len - at) {
			break;
		}
		err = situ_walk_eval(&elements, body, ctx_load, &one,
		                     (int64_t)(ctx->len - at - extent), &adds);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || adds < 0) {
			adds = 0;
		}
		at    += extent;
		n     += 1u;
		total += adds > (int64_t)UINT32_MAX ? (int64_t)UINT32_MAX : adds;
	}
	*out = total < goal ? (int64_t)n + 1 : (int64_t)n;
	return SITU_WALK_OK;
}

static situ_walk_err ctx_load(void *raw, situ_walk_ask what, uint32_t index,
                              int32_t base, int64_t *out)
{
	walk_ctx *ctx = (walk_ctx *)raw;

	if (what == SITU_WALK_ASK_INDEX) {
		return SITU_WALK_UNSUPPORTED;	/* no element is being handed any */
	}

	/* `offset(s)`: this frame's distance from the root a validation began
	 * over, which every nested walk is handed as `message` (26.1045). */
	if (what == SITU_WALK_ASK_HERE) {
		*out = ctx->image->root != NULL
		       ? (int64_t)(ctx->message - ctx->image->root) : 0;
		return SITU_WALK_OK;
	}

	/* A member of the struct `base` bytes into this frame, zero included:
	 * asked of that struct over its own bytes, where its own walk finds one
	 * the message places (26.1393). */
	if (what == SITU_WALK_ASK_OFFSET_IN || what == SITU_WALK_ASK_VALUE_IN) {
		situ_walk_placement held;
		situ_walk_image     bound;
		int64_t             values[SITU_WALK_ARGUMENTS_MAX];
		walk_ctx            inner = *ctx;
		situ_walk_err       found = situ_walk_placement_at(ctx->image, index,
		                                                   &held);
		if (found != SITU_WALK_OK) {
			return found;
		}
		if ((held.text_flags & SITU_WALK_PARAMETER) != 0u) {
			return SITU_WALK_UNSUPPORTED;
		}
		if (base < 0 || (uint32_t)base > ctx->len) {
			return SITU_WALK_BOUNDS;
		}
		found = owner_of(ctx->image, index, &inner.shape);
		if (found != SITU_WALK_OK) {
			return found;
		}
		inner.message += (uint32_t)base;
		inner.len     -= (uint32_t)base;
		if (!holds_minimum(ctx->image, inner.shape, inner.len)) {
			return SITU_WALK_BOUNDS;
		}
		found = handed_at(ctx, inner.shape, (uint32_t)base, values, &bound);
		if (found != SITU_WALK_OK) {
			return found;
		}
		inner.image = &bound;
		found = ctx_load(&inner, what == SITU_WALK_ASK_OFFSET_IN
		                         ? SITU_WALK_ASK_OFFSET
		                         : SITU_WALK_ASK_VALUE, index, 0, out);
		if (found == SITU_WALK_OK && what == SITU_WALK_ASK_OFFSET_IN) {
			*out += base;
		}
		return found;
	}

	/* A token test (26.1082): the member's span against the arm the code
	 * carries at `base`, compared whole, folding ASCII case where the set
	 * does. A span the frame does not hold spells nothing, as each
	 * backend's `which` over its clamped pointer and length answers. */
	/* A `let` (26.1102): its own program over this frame, held to its width and
	 * read back signed where the let is, as `situ_walk_let` holds it. */
	/* A rule over a run's elements (26.1170): the run walked once with a
	 * tally, as `report._rule_value` walks it. */
	/* A run's bytes against a grammar (26.1493), read as `[matches]`
	 * reads them: its content, a delimiter not among them. */
	if (what == SITU_WALK_ASK_MATCHES) {
		uint32_t      at_bits = 0u;
		uint32_t      wide    = 0u;
		uint32_t      content = 0u;
		situ_walk_err err     = situ_walk_offset_bits(ctx->image, ctx->message,
		                                              ctx->len, ctx->shape,
		                                              index, &at_bits);
		if (err == SITU_WALK_OK) {
			err = situ_walk_size_bits(ctx->image, ctx->message, ctx->len,
			                          ctx->shape, index, &wide);
		}
		if (err != SITU_WALK_OK) {
			return err;
		}
		content = wide / 8u;
		if (delimiter_rules(ctx->image, index) != NULL) {
			int      terminated = 0;
			uint32_t took       = 0u;

			err = arm_scan(ctx->image, ctx->message, ctx->len,
			               ctx->shape, index, 0u, at_bits / 8u, &content, &terminated, &took);
			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		if (at_bits / 8u > ctx->len || content > ctx->len - at_bits / 8u) {
			return SITU_WALK_BOUNDS;
		}
		{
			const int ok = grammar_accepts(ctx->image, (int64_t)base,
			                               ctx->message + at_bits / 8u,
			                               content);
			if (ok < 0) {
				return SITU_WALK_MALFORMED;
			}
			*out = ok ? 1 : 0;
		}
		return SITU_WALK_OK;
	}

	if (what == SITU_WALK_ASK_RULE) {
		/* On the stack, not static: a walk shares nothing between
		 * threads (26.1137), and 2 KB is what `unique`'s keys cost. */
		rule_tally        tally;
		situ_walk_err     verdict = SITU_WALK_OK;
		const uint8_t    *row;

		if (ctx->image->run_rules == NULL
		    || index >= ctx->image->run_rule_count) {
			return SITU_WALK_MALFORMED;
		}
		row = ctx->image->run_rules + index * ctx->image->run_rule_stride;
		tally.kind     = row[8];
		tally.body     = u32_at(row + 12u);
		/* The struct's own arm (26.1551): `run` is the variant and
		 * `element` the arm, the answer its member's value or whether it
		 * is there. Kinds 10 and 11 are of what a run of its bytes holds,
		 * the run in both places (26.2009). */
		if (tally.kind == 6u || tally.kind == 7u || tally.kind == 10u
		    || tally.kind == 11u) {
			int64_t             value = 0;
			int                 past  = 0;
			int                 there = 0;
			const situ_walk_err took  = element_member(
			        ctx->image, ctx->message, 0u, ctx->len, ctx->shape,
			        ctx->depth, tally.body, u32_at(row), u32_at(row + 4u),
			        &value, &past, &there);

			if (took != SITU_WALK_OK) {
				return took;
			}
			*out = base != 0 ? past : (tally.kind & 1u) != 0u ? there
			                 : value;
			return SITU_WALK_OK;
		}
		tally.key      = u32_at(row + 16u);
		uint32_t run   = u32_at(row);

		if ((tally.kind == 8u || tally.kind == 9u)
		    && run == SITU_WALK_NONE && tally.key < 32u) {
			/* `after` (26.1569), `key` how many stages, and `sum`
			 * (26.1571): the run is where the element's struct goes. */
			run = u32_at(row + 4u);
		} else if (tally.kind > 4u) {
			return SITU_WALK_UNSUPPORTED;
		}
		tally.stage    = 0u;
		tally.total    = 0;
		tally.pairs    = 0;
		tally.hits     = 0u;
		tally.n        = 0u;
		tally.repeated = 0;
		tally.kept     = 0u;
		tally.outers   = 0u;
		tally.absent   = 0;
		/* Each read of the enclosing struct, once, over its view, in slot
		 * order (26.1487). */
		for (uint32_t o = 0u; o < ctx->image->rule_outer_count; o++) {
			const uint8_t *read = ctx->image->rule_outers
			                      + (size_t)o * ctx->image->rule_outer_stride;

			if (u32_at(read) != index) {
				continue;
			}
			if (u32_at(read + 4u) != tally.outers) {
				return SITU_WALK_MALFORMED;
			}
			if (tally.outers >= RULE_OUTER_MOST) {
				return SITU_WALK_UNSUPPORTED;
			}
			int64_t             read_value = 0;
			int                 read_past  = 0;
			situ_walk_err       read_err   = SITU_WALK_OK;

			tally.through[tally.outers] = NULL;
			if (u32_at(read + 12u) == RULE_THIS_ELEMENT
			    || u32_at(read + 12u) == RULE_ELEMENT_HOLDS) {
				tally.through[tally.outers] = read;
			} else if (u32_at(read + 12u) == RULE_ELEMENT_BEFORE) {
				tally.through[tally.outers] = read;
				tally.pairs = 1;
			} else if (u32_at(read + 12u) == SITU_WALK_NONE) {
				read_err = read_whole(ctx->image, u32_at(read + 8u), ctx,
				                      &read_value, &read_past);
			} else {
				/* One element's member by position (26.1488): the run
				 * walked to it as the rule's own walk is. */
				rule_tally    item;
				situ_walk_err item_verdict = SITU_WALK_OK;

				item.kind     = 5u;
				item.body     = u32_at(read + 8u);
				item.key      = u32_at(read + 16u);
				item.variant  = u32_at(read + 20u);
				item.arm      = u32_at(read + 24u);
				item.n        = 0u;
				item.hits     = 0u;
				item.found    = 0;
				item.value    = 0;
				item.found_past = 0;
				item.outers   = 0u;
				item.absent   = 0;
				read_err = run_elements_walk(ctx->image, ctx->message,
				                             ctx->len, ctx->shape,
				                             u32_at(read + 12u), ctx->depth,
				                             SITU_WALK_NONE,
				                             u32_at(read + 12u),
				                             &item_verdict, NULL, &item);
				read_value = item.value;
				read_past  = item.found_past;
				if (!item.found) {
					tally.absent = 1;
				}
			}
			if (read_err != SITU_WALK_OK) {
				return read_err;
			}
			tally.outer[tally.outers] = read_value;
			tally.past[tally.outers]  = read_past;
			tally.outers += 1u;
		}
		const situ_walk_err err = run_elements_walk(ctx->image, ctx->message,
		                                            ctx->len, ctx->shape,
		                                            run, ctx->depth,
		                                            SITU_WALK_NONE,
		                                            run, &verdict,
		                                            NULL, &tally);
		if (err != SITU_WALK_OK) {
			return err;
		}
		*out = tally.kind == 0u ? (tally.hits != 0u)
		       : tally.kind == 1u ? (tally.hits + (tally.pairs ? 1u : 0u)
		                             >= tally.n)
		       : tally.kind == 2u || tally.kind == 4u ? (int64_t)tally.hits
		       : tally.kind == 8u ? (tally.stage == tally.key)
		       : tally.kind == 9u ? tally.total
		       : !tally.repeated;
		return SITU_WALK_OK;
	}

	if (what == SITU_WALK_ASK_LET) {
		const uint8_t *row;
		int64_t        held = 0;
		uint64_t       value;
		uint32_t       bits;

		if (ctx->image->lets == NULL || index >= ctx->image->let_count) {
			return SITU_WALK_MALFORMED;
		}
		row  = ctx->image->lets + index * ctx->image->let_stride;
		bits = row[12];
		if (bits == 0u || bits > 64u) {
			return SITU_WALK_MALFORMED;
		}
		const situ_walk_err err = situ_walk_eval(ctx->image, u32_at(row + 8u),
		                                         ctx_load, ctx,
		                                         (int64_t)ctx->len, &held);
		if (err != SITU_WALK_OK) {
			return err;
		}
		value = (uint64_t)held;
		if (bits < 64u) {
			value &= ((uint64_t)1 << bits) - 1u;
			if (row[13] != 0u && (value >> (bits - 1u)) != 0u) {
				value |= ~(((uint64_t)1 << bits) - 1u);
			}
		}
		*out = base == 1 ? (bits == 64u && row[13] == 0u && value >> 63 != 0u)
		                 : (int64_t)value;
		return SITU_WALK_OK;
	}

	if (what == SITU_WALK_ASK_SPELLS) {
		const uint8_t *operand = ctx->image->code + (uint32_t)base;
		const uint8_t  fold    = (uint8_t)(operand[0] & 1u);
		const uint32_t width   = operand[1];
		const uint8_t *run     = operand + 2;
		const uint8_t *held    = NULL;
		uint32_t       count   = 0u;
		const situ_walk_err err = situ_walk_bytes(ctx->image, ctx->message,
		                                          ctx->len, ctx->shape,
		                                          index, &held, &count);
		*out = 0;
		if (err != SITU_WALK_OK || count != width) {
			return err == SITU_WALK_UNSUPPORTED ? err : SITU_WALK_OK;
		}
		for (uint32_t i = 0u; i < width; i++) {
			uint8_t a = held[i], b = run[i];
			if (fold) {
				a = (uint8_t)(a >= 'A' && a <= 'Z' ? a + 32u : a);
				b = (uint8_t)(b >= 'A' && b <= 'Z' ? b + 32u : b);
			}
			if (a != b) {
				return SITU_WALK_OK;
			}
		}
		*out = 1;
		return SITU_WALK_OK;
	}

	/* A relation's `arg_field` names a message this callback does not
	 * hold one of two of; answering from the one it does would answer a
	 * question about another pair (26.755). */
	if (what == SITU_WALK_ASK_ARG_REQUEST
	    || what == SITU_WALK_ASK_ARG_RESPONSE) {
		return SITU_WALK_UNSUPPORTED;
	}

	/* The three builtins that are not a value read. Each descends through
	 * the same `depth` the ctx carries, for the reason the struct's own
	 * comment gives: a callback that started the count again would be a
	 * hole in the bound rather than a bound.
	 *
	 * BYTES, not bits, because that is what `walker/vm.py` hands its own
	 * evaluator. The two walkers would otherwise disagree by a factor of
	 * eight on every expression naming `size(...)`, each self-consistently.
	 */
	if (what == SITU_WALK_ASK_SIZE || what == SITU_WALK_ASK_OFFSET) {
		uint32_t bits = 0u;
		situ_walk_err err;

		if (what == SITU_WALK_ASK_SIZE) {
			err = size_bits_deep(ctx->image, ctx->message, ctx->len,
			                     ctx->shape, index, ctx->depth, &bits);
		} else {
			err = offset_bits_deep(ctx->image, ctx->message, ctx->len,
			                       ctx->shape, index, ctx->depth, &bits);
		}

		if (err != SITU_WALK_OK) {
			return err;
		}
		*out = (int64_t)(bits / 8u);
		return SITU_WALK_OK;
	}
	if (what == SITU_WALK_ASK_COUNT) {
		uint32_t held = 0u;
		const situ_walk_err err = situ_walk_count(ctx->image, ctx->message,
		                                          ctx->len, ctx->shape,
		                                          index, &held);
		situ_walk_placement run;

		if (err != SITU_WALK_OK) {
			return err;
		}
		/* What the frame has of a run of numbers, as the four languages
		 * count the slice they hand out: one of a stated length is all
		 * there or not at all (26.2010). */
		if (situ_walk_placement_at(ctx->image, index, &run) == SITU_WALK_OK
		    && run.type_struct == SITU_WALK_NONE
		    && run.element_bits != SITU_WALK_NONE && run.element_bits != 0u
		    && run.element_bits % 8u == 0u
		    && delimiter_rules(ctx->image, index) == NULL) {
			uint32_t bits = 0u;
			const situ_walk_err placed = offset_bits_deep(ctx->image,
			                       ctx->message, ctx->len, ctx->shape, index,
			                       ctx->depth, &bits);

			if (placed != SITU_WALK_OK) {
				return placed;
			}

			const uint32_t room = bits / 8u < ctx->len
			                      ? (ctx->len - bits / 8u)
			                        / (run.element_bits / 8u) : 0u;

			if (held > room) {
				held = run.array_count != SITU_WALK_NONE ? 0u : room;
			}
		}
		*out = (int64_t)held;
		return SITU_WALK_OK;
	}
	if (what == SITU_WALK_ASK_ELEMENT_AT_IN
	    || what == SITU_WALK_ASK_ELEMENT_VALUE_IN) {
		const int      where   = what == SITU_WALK_ASK_ELEMENT_AT_IN;
		const int64_t  start   = *out;
		const uint32_t variant = variant_of_arm(ctx->image, index);
		walk_ctx       below   = *ctx;
		situ_walk_err  err     = owner_of(ctx->image,
		                                  variant != SITU_WALK_NONE
		                                  ? variant : index, &below.shape);

		*out = where ? -1 : 0;
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (start < 0 || start > (int64_t)ctx->len
		    || !holds_minimum(ctx->image, below.shape,
		                      ctx->len - (uint32_t)start)) {
			return SITU_WALK_OK;
		}
		below.message += (uint32_t)start;
		below.len     -= (uint32_t)start;
		below.depth   += 1u;
		err = ctx_load(&below, where ? SITU_WALK_ASK_ELEMENT_AT
		                             : SITU_WALK_ASK_ELEMENT_VALUE,
		               index, base, out);
		if (err == SITU_WALK_OK && where && *out >= 0) {
			*out += start;
		}
		return err;
	}
	if (what == SITU_WALK_ASK_ELEMENT_AT
	    || what == SITU_WALK_ASK_ELEMENT_VALUE) {
		/* `situ_element_u64`'s rule: an element the run has and the frame
		 * holds whole, or none (26.1895). */
		situ_walk_placement run;
		uint32_t count = 0u;
		uint32_t bits  = 0u;
		uint32_t width = 0u;
		uint32_t start = 0u;
		uint32_t limit = ctx->len;
		uint64_t value = 0u;
		uint32_t variant = SITU_WALK_NONE;
		situ_walk_err err = situ_walk_placement_at(ctx->image, index, &run);

		*out = what == SITU_WALK_ASK_ELEMENT_AT ? -1 : 0;
		if (err != SITU_WALK_OK) {
			return err;
		}
		width = run.element_bits;
		if (run.type_struct != SITU_WALK_NONE) {
			width = minimum_bits(ctx->image, run.type_struct);
		}
		if (width == 0u || width == SITU_WALK_NONE || width % 8u != 0u) {
			return SITU_WALK_UNSUPPORTED;
		}
		width /= 8u;
		/* An arm's member is a run of one, where its arm is the one chosen
		 * (26.1896). */
		variant = variant_of_arm(ctx->image, index);
		/* Nothing starts behind the frame, and what counts or chooses it
		 * may be behind that as well (26.1947). */
		err = offset_bits_deep(ctx->image, ctx->message, ctx->len, ctx->shape,
		                       variant == SITU_WALK_NONE ? index : variant,
		                       ctx->depth, &bits);
		if (err != SITU_WALK_OK && err != SITU_WALK_BOUNDS) {
			return err;
		}
		start = bits / 8u;
		if (err == SITU_WALK_BOUNDS || start >= limit) {
			return SITU_WALK_OK;
		}
		if (variant != SITU_WALK_NONE) {
			uint32_t chosen  = SITU_WALK_NONE;
			int      refused = 0;

			err = variant_arm(ctx->image, ctx->message, ctx->len, ctx->shape,
			                  variant, ctx->depth + 1u, &chosen,
			                  &refused);
			if (err == SITU_WALK_OK && chosen != index) {
				return SITU_WALK_OK;
			}
			count = 1u;
		} else {
			err = situ_walk_count(ctx->image, ctx->message, ctx->len,
			                      ctx->shape, index, &count);
		}
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (variant != SITU_WALK_NONE) {
			situ_walk_placement holder;
			uint32_t            size = 0u;

			err = situ_walk_placement_at(ctx->image, variant, &holder);
			if (err == SITU_WALK_OK && holder.size_code != SITU_WALK_NONE) {
				err = size_bits_deep(ctx->image, ctx->message, ctx->len,
				                     ctx->shape, variant, ctx->depth + 1u,
				                     &size);
				if (err == SITU_WALK_OK && start <= limit
				    && size / 8u < limit - start) {
					limit = start + size / 8u;
				}
			}
			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		if (base < 0 || (uint32_t)base >= count || start > limit
		    || (uint32_t)base >= (limit - start) / width) {
			return SITU_WALK_OK;
		}
		start += (uint32_t)base * width;
		if (what == SITU_WALK_ASK_ELEMENT_AT) {
			*out = (int64_t)start;
			return SITU_WALK_OK;
		}
		if (width > 8u) {
			return SITU_WALK_UNSUPPORTED;
		}
		for (uint32_t byte = 0u; byte < width; byte++) {
			value = (value << 8) | ctx->message[
			        start + (run.endian == ENDIAN_LITTLE
			                 ? width - 1u - byte : byte)];
		}
		if ((run.flags & SITU_WALK_SIGNED) != 0u && width < 8u
		    && (value >> (width * 8u - 1u)) != 0u) {
			value |= ~(((uint64_t)1 << (width * 8u)) - 1u);
		}
		*out = (int64_t)value;
		return SITU_WALK_OK;
	}
	if (what == SITU_WALK_ASK_TALLY) {
		return run_tally(ctx, index, (uint32_t)base, out);
	}
	if (what == SITU_WALK_ASK_SUM) {
		/* `situ_sum_run`'s rule: only the elements the frame holds, and
		 * saturating at 32 bits (26.896). */
		situ_walk_placement run;
		uint32_t count = 0u;
		uint32_t bits  = 0u;
		uint64_t total = 0u;
		situ_walk_err err = situ_walk_placement_at(ctx->image, index, &run);

		/* A fixed-width text number's elements are its characters
		 * (26.949), as many as its digits; `situ_walk_count` declines
		 * one, its bracket being no count of elements. */
		if (err == SITU_WALK_OK && run.radix != 0u && run.radix_digits != 0u) {
			count = run.radix_digits;
		} else if (err == SITU_WALK_OK) {
			err = situ_walk_count(ctx->image, ctx->message, ctx->len,
			                      ctx->shape, index, &count);
		}
		if (err == SITU_WALK_OK) {
			err = offset_bits_deep(ctx->image, ctx->message, ctx->len,
			                       ctx->shape, index, ctx->depth, &bits);
		}
		if (err != SITU_WALK_OK) {
			return err;
		}
		/* A text number's elements are its characters (26.949). */
		const uint32_t width = run.radix != 0u ? 1u : run.element_bits / 8u;
		const uint32_t start = bits / 8u;

		if (width == 0u) {
			return SITU_WALK_UNSUPPORTED;
		}
		for (uint32_t at = 0u; at < count; at++) {
			const uint64_t end = (uint64_t)start + (uint64_t)(at + 1u) * width;
			uint64_t value = 0u;

			if (end > ctx->len) {
				break;
			}
			for (uint32_t byte = 0u; byte < width; byte++) {
				uint32_t from = byte;

				if (run.endian == ENDIAN_LITTLE) {
					from = width - 1u - byte;
				}
				value = (value << 8) | ctx->message[start + at * width + from];
			}
			total += value;
			if (total > 0xFFFFFFFFu) {
				total = 0xFFFFFFFFu;
				break;
			}
		}
		*out = (int64_t)total;
		return SITU_WALK_OK;
	}

	/* A field of a struct `base` bytes into the frame (FIELD_IN, FIELD_AT):
	 * read as that struct over its own bytes, so a text number is parsed,
	 * a varint decoded and the lax rules below apply as they do to a field
	 * of the frame. This read the raw bits instead -- a `decimal` field's
	 * ASCII as a number -- which nothing reached until FIELD_AT let a struct
	 * after a run be read at all (26.1178). */
	const uint8_t *message = ctx->message;
	uint32_t       len     = ctx->len;
	uint32_t       shape   = ctx->shape;
	const situ_walk_image *image = ctx->image;
	situ_walk_image        bound;
	int64_t                values[SITU_WALK_ARGUMENTS_MAX];

	if (base != 0) {
		situ_walk_placement held;
		situ_walk_err       found = situ_walk_placement_at(ctx->image, index,
		                                                   &held);
		if (found != SITU_WALK_OK) {
			return found;
		}
		/* A nested struct's argument is its parent's to hand (0050), and
		 * a read from outside has none to give. */
		if ((held.text_flags & SITU_WALK_PARAMETER) != 0u) {
			return SITU_WALK_UNSUPPORTED;
		}
		if (base < 0) {
			return SITU_WALK_MALFORMED;
		}
		if ((uint32_t)base > len) {
			return SITU_WALK_BOUNDS;
		}
		found = owner_of(ctx->image, index, &shape);
		if (found != SITU_WALK_OK) {
			return found;
		}
		message += (uint32_t)base;
		len     -= (uint32_t)base;
		if (!holds_minimum(ctx->image, shape, len)) {
			return SITU_WALK_BOUNDS;
		}
		found = handed_at(ctx, shape, (uint32_t)base, values, &bound);
		if (found != SITU_WALK_OK) {
			return found;
		}
		image = &bound;
	}

	/* A label of bytes is the word it is compared as, the one run an
	 * expression may name (26.1970). */
	uint64_t            value = 0u;
	int                 run   = 0;
	situ_walk_err       err;
	situ_walk_placement label;

	err = situ_walk_placement_at(image, index, &label);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (label.array_count != SITU_WALK_NONE && label.radix == 0u) {
		err = run_word(image, message, len, shape, index, &value, &run);
	}
	if (!run) {
		err = read_deep(image, message, len, shape, index, ctx->depth,
		                &value);
	}
	if (err != SITU_WALK_OK) {
		/* The lax half of a distinction every backend makes. C emits two
		 * readers for a text number: `_get`, which returns an error when
		 * the bytes are not digits, and `_value`, which cannot fail and
		 * yields zero when they are not. An EXPRESSION calls `_value` --
		 * a length is needed to place the next member whether or not the
		 * field parsed -- and `validate` calls `_get`, which is where a
		 * field that is not a number is called malformed.
		 *
		 * This read both through the strict one, so `example/cpio` over
		 * bytes that are not hex digits refused the length and every
		 * member after it: `110 refused refused refused refused` where
		 * `walk.py` and the four backends say `110 0 2 0 0`.
		 *
		 * `walk.py` carried this same fault and its `_value_of` records
		 * the fix; this walker is the second implementation of that
		 * module and did not inherit it, which is 26.263's shape a third
		 * time (26.271). */
		situ_walk_placement held;

		if (err != SITU_WALK_CONSTRAINT && err != SITU_WALK_BOUNDS) {
			return err;
		}
		if (situ_walk_placement_at(ctx->image, index, &held)
		                != SITU_WALK_OK) {
			return err;
		}
		/* And a varint's `_value`, for the same reason: an element cut
		 * inside its length is measured by the backends, whose read is zero
		 * there (26.921). */
		if (varint_rules(ctx->image, index) != NULL
		    && held.array_count == SITU_WALK_NONE
		    && held.size_code == SITU_WALK_NONE) {
			*out = 0;
			return SITU_WALK_OK;
		}
		if (err != SITU_WALK_CONSTRAINT || held.radix == 0u) {
			return err;
		}
		*out = 0;
		return SITU_WALK_OK;
	}
	/* And held to the member's domain, which `_value` parses against:
	 * `4294967296` in a `decimal u32` is no value of it, and every backend
	 * reads 0 where this read the number (26.1079). The digits row carries
	 * the ceiling; a signed member's floor is one below its negation. */
	{
		situ_walk_placement held;

		if (situ_walk_placement_at(ctx->image, index, &held) == SITU_WALK_OK
		                && held.radix != 0u
		                && digits_out_of_domain(ctx->image, index, &held,
		                                        value)) {
			*out = 0;
			return SITU_WALK_OK;
		}
	}
	*out = (int64_t)value;
	return SITU_WALK_OK;
}

/* `ctx_load` for a length and for a `while`: a field of a struct the frame
 * does not hold the least of is 0 there, as every reader takes it, where a
 * place that reads one is refused (26.2043; `walk.Stump`). */
static situ_walk_err length_load(void *raw, situ_walk_ask what, uint32_t index,
                                 int32_t base, int64_t *out)
{
	const situ_walk_err err = ctx_load(raw, what, index, base, out);

	if (err != SITU_WALK_BOUNDS
	    || (what != SITU_WALK_ASK_VALUE_IN
	        && (what != SITU_WALK_ASK_VALUE || base == 0))) {
		return err;
	}
	*out = 0;
	return SITU_WALK_OK;
}

/* -- variants ------------------------------------------------------------ */

/* `image_arm.arm_flags`: which of the three kinds of arm a row is. */
#define ARM_DEFAULT 0x01u	/* `default:` -- selected by anything unmatched */
#define ARM_ERROR   0x02u	/* `error` -- selects nothing, for a value or the rest */

/* The first row of a variant's arms, or NULL where it has none.
 *
 * One row per arm, so a variant has several. They are contiguous because the
 * table is sorted by placement, and the search lands on one of them rather
 * than on the first -- so walk back. Bounded by the table, and by the rows
 * before it belonging to a different placement. */
static const uint8_t *arm_rows(const situ_walk_image *image, uint32_t index,
                               uint32_t *count)
{
	const uint8_t *found = table_row(image->arms, image->arm_count,
	                                 image->arm_stride, index);
	if (found == NULL) {
		return NULL;
	}

	while (found > image->arms
	                && u32_at(found - image->arm_stride) == index) {
		found -= image->arm_stride;
	}

	const uint8_t *last = image->arms + image->arm_count * image->arm_stride;
	uint32_t       n    = 0u;
	while (found + n * image->arm_stride < last
	                && u32_at(found + n * image->arm_stride) == index) {
		n += 1u;
	}

	*count = n;
	return found;
}

/* Whether a variant chooses this member: it is there for one choice and not
 * another, so it is no plain scalar of the region it stands in (26.1834). */
static uint32_t variant_of_arm(const situ_walk_image *image, uint32_t index)
{
	for (uint32_t i = 0u; i < image->arm_count; i++) {
		const uint8_t *row = image->arms + i * image->arm_stride;

		if (u32_at(row + 4) == index) {
			return u32_at(row);
		}
	}
	return SITU_WALK_NONE;
}

static int is_an_arm(const situ_walk_image *image, uint32_t index)
{
	return variant_of_arm(image, index) != SITU_WALK_NONE;
}

/* The public half of `arm_rows`, so a caller can reach an arm's placement.
 *
 * `situ_walk_bytes`, `situ_walk_count` and `situ_walk_element` take an
 * arm's placement and always have; nothing could learn the placement, so
 * the two walkers compared a variant's verdict and never its contents. */
situ_walk_err situ_walk_arms(const situ_walk_image *image, uint32_t index,
                             uint32_t *count)
{
	if (index >= image->placement_count) {
		return SITU_WALK_BOUNDS;
	}

	uint32_t       n    = 0u;
	const uint8_t *rows = arm_rows(image, index, &n);
	if (rows == NULL || n == 0u) {
		return SITU_WALK_UNSUPPORTED;
	}

	*count = n;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_arm_at(const situ_walk_image *image, uint32_t index,
                               uint32_t which, situ_walk_arm *out)
{
	uint32_t count = 0u;
	const situ_walk_err err = situ_walk_arms(image, index, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (which >= count) {
		return SITU_WALK_BOUNDS;
	}

	uint32_t       n   = 0u;
	const uint8_t *row = arm_rows(image, index, &n)
	                     + which * image->arm_stride;

	/* The same four offsets `variant_bits` reads, and deliberately the only
	 * other place in this file that knows them. A second decoder of one row
	 * format is a second thing to be wrong about it. */
	out->chosen  = u32_at(row + 4);
	out->when    = i64_at(row + 8);
	out->selects = u32_at(row + 16);
	out->flags   = row[20];

	return SITU_WALK_OK;
}

/* A variant's extent: the arm the discriminant selects, not the worst case
 * and not the minimum.
 *
 * "It cannot be computed" is often "it is not a constant" (invariant 37). A
 * variant's extent is a switch: read the discriminant this message carries,
 * take the arm it names, and the answer is that arm's size. Using the
 * minimum instead made a dnsname label one byte long and walked thirty-nine
 * of them through a thirty-eight byte buffer.
 *
 * A discriminant naming no arm is nought bytes rather than a refusal. That
 * is a malformed message and saying so is `validate`'s job, not the
 * extent's -- the generated C has the same `: 0u`, and refusing here counted
 * zero dnsname labels where every backend counted one.
 */
/* `image_struct.struct_flags`, at byte 12 of the entry.
 *
 * Bit 0: whether the image carries *every* check this struct needs. The
 * packer sets it, and a walker that ignored it would report OK for a struct
 * whose rules it was never given.
 *
 * Bit 1: whether one instance can be measured from its own bytes. A struct
 * that ends at its frame rather than at a length it carries has no extent of
 * its own, so nothing may descend into one. */
#define STRUCT_VALIDATABLE 0x01u
#define STRUCT_MEASURABLE  0x02u
/* Runs to the end of whatever frame it is handed, so the frame and not a
 * walked sum is its span (26.907). */
#define STRUCT_TO_THE_END  0x04u
/* A minimum of zero no message reaches, which a struct holding the recursion
 * is given: CBOR's `pair` (26.1196). */
#define STRUCT_NEVER_EMPTY 0x08u

static situ_walk_err remaining_at(const situ_walk_image *image,
                                  const uint8_t *message, uint32_t len,
                                  uint32_t shape, uint32_t index,
                                  uint32_t depth, uint64_t *out);

/* How many bytes the selected arm occupies.
 *
 * An arm that is a variable-length struct is measured here rather than
 * through `size_bits_deep`, which cannot: its nested-struct branch tests
 * that the member belongs to THIS struct, and an arm does not -- so an arm
 * fell through to the record's own `size_bits`, which is the MINIMUM. That
 * is the fault this file already records `qname` catching one construct
 * over, and it stayed invisible until a schema recursed through an arm,
 * where the minimum is the struct with the recursion left out.
 *
 * The arm starts where the variant does, which is what makes it measurable
 * without asking for the arm's own offset -- and asking would place the
 * variant, whose extent is this. */
static situ_walk_err arm_bits(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t variant,
                              uint32_t chosen, uint32_t depth, uint32_t *out)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, chosen, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* Placed by `at`, so none of its bytes are the variant's (26.1044):
	 * the four backends measure such an arm as nothing. */
	if (held.located_code != SITU_WALK_NONE) {
		*out = 0u;
		return SITU_WALK_OK;
	}

	/* From where the variant starts, as a struct arm is below: asking the
	 * chain for the arm walks the variant whose extent this is. Clamped to
	 * the frame, as `content_bits_deep`'s pad is by the chain (26.578). */
	if (held.pad_to != 0u) {
		const uint32_t unit = (uint32_t)held.pad_to * 8u;
		const uint32_t room = len > 0x1fffffffu ? 0xffffffffu : len * 8u;
		uint32_t       off  = 0u;

		err = offset_bits_deep(image, message, len, shape, variant, depth,
		                       &off);
		if (err != SITU_WALK_OK) {
			return err;
		}
		const uint32_t rem = off % unit;
		const uint32_t pad = rem != 0u ? unit - rem : 0u;
		situ_walk_placement where;

		/* Clamped only where the variant's start is dynamic: at a static
		 * one the arm's pad has the size the layout gives it, and a frame
		 * short of it is BOUNDS, as the four backends answer (26.1142). */
		if (situ_walk_placement_at(image, variant, &where) == SITU_WALK_OK
		                && (where.flags & SITU_WALK_OFFSET_KNOWN) != 0u) {
			*out = pad;
			return SITU_WALK_OK;
		}
		*out = off >= room ? 0u : (pad < room - off ? pad : room - off);
		return SITU_WALK_OK;
	}

	/* A run of records to the frame's end is as long as the frame, not as
	 * far as whole records reach: a member as long as those hid the one the
	 * frame cuts from `situ_walk_validate` (26.907, 26.1788). */
	if (held.type_struct != SITU_WALK_NONE
	                && size_code_is_bytes(image, held.size_code)) {
		uint64_t rest = 0u;

		err  = remaining_at(image, message, len, shape, variant, depth, &rest);
		*out = rest > 0x1fffffffu ? 0xffffffffu : (uint32_t)rest * 8u;
		return err;
	}

	if (held.type_struct != SITU_WALK_NONE
	                && held.type_struct < image->struct_count
	                && held.array_count == SITU_WALK_NONE
	                && held.size_code == SITU_WALK_NONE
	                && held.repeat_code == SITU_WALK_NONE
	                && delimiter_rules(image, chosen) == NULL) {
		const uint8_t *inner = image->structs
		                       + held.type_struct * image->struct_stride;

		if (u32_at(inner + 8) == SITU_WALK_NONE
		                && (u32_at(inner + 12) & STRUCT_MEASURABLE) != 0u) {
			uint32_t at = 0u;

			err = offset_bits_deep(image, message, len, shape, variant,
			                       depth, &at);
			if (err != SITU_WALK_OK) {
				return err;
			}
			at /= 8u;
			if (at > len) {
				return SITU_WALK_BOUNDS;
			}

			int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
			situ_walk_image bound;
			err = child_binding(image, message, len, shape, chosen, depth,
			                    held.type_struct, handed, &bound);
			if (err != SITU_WALK_OK) {
				return err;
			}

			walk_sizes sizes;

			hold_sizes(&bound, &sizes, held.type_struct);
			uint32_t extent = 0u;
			err = struct_extent(&bound, message + at, len - at,
			                    held.type_struct, depth + 1u, &extent);
			if (err != SITU_WALK_OK) {
				return err;
			}
			*out = extent * 8u;
			return SITU_WALK_OK;
		}
	}
	/* At this struct's own depth: a run counts its elements one deeper
	 * itself, and one more here refused a tree a level early where the arm
	 * held a run of them (26.1788). */
	err = size_bits_deep(image, message, len, shape, chosen, depth, out);
	if (err == SITU_WALK_OK) {
		*out = spanned(image, chosen, &held, *out);
	}
	return err;
}

/* `switch (remaining)`'s value (26.1125): the bytes from variant `index` to
 * the end of the shape's bytes, as a size reads `remaining` (26.986). The
 * Python walker's `remaining_at`. */
static situ_walk_err remaining_at(const situ_walk_image *image,
                                  const uint8_t *message, uint32_t len,
                                  uint32_t shape, uint32_t index,
                                  uint32_t depth, uint64_t *out)
{
	uint32_t      bits = 0u;
	situ_walk_err err  = offset_bits_deep(image, message, len, shape, index,
	                                      depth, &bits);
	if (err != SITU_WALK_OK) {
		return err;
	}
	*out = len > bits / 8u ? (uint64_t)(len - bits / 8u) : 0u;
	return SITU_WALK_OK;
}

/* Which arm this variant's discriminant selects, SITU_WALK_NONE for an arm
 * with nothing in it and for no arm at all: both measure zero. `walk.chosen_arm`,
 * and one loop for its reason: two would be two answers to which arm a message
 * selects. */
/* A byte-run enum selecting an arm, as the word its cases were folded to:
 * first byte most significant (26.1468). The one run the solver lets
 * select an arm, and at most eight bytes. `*run` says whether `selects` was
 * a run at all; where it was not, nothing is read. `walk.run_word`. */
static situ_walk_err run_word(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t selects,
                              uint64_t *value, int *run)
{
	situ_walk_placement disc;
	const uint8_t      *bytes = NULL;
	uint32_t            count = 0u;
	situ_walk_err       err;

	*run = 0;
	if ((selects & SITU_WALK_PROGRAM) != 0u) {
		return SITU_WALK_OK;
	}
	err = situ_walk_placement_at(image, selects, &disc);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (disc.array_count == SITU_WALK_NONE
	    && disc.size_code == SITU_WALK_NONE) {
		return SITU_WALK_OK;
	}
	*run = 1;
	err  = situ_walk_bytes(image, message, len, shape, selects, &bytes,
	                       &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (count > 8u) {
		return SITU_WALK_UNSUPPORTED;
	}
	*value = 0u;
	for (uint32_t i = 0u; i < count; i++) {
		*value = (*value << 8) | bytes[i];
	}
	return SITU_WALK_OK;
}

static situ_walk_err variant_arm(const situ_walk_image *image,
                                 const uint8_t *message, uint32_t len,
                                 uint32_t shape, uint32_t index,
                                 uint32_t depth, uint32_t *out,
                                 int *refused)
{
	uint32_t       count = 0u;
	const uint8_t *rows  = arm_rows(image, index, &count);
	if (rows == NULL || count == 0u) {
		return SITU_WALK_UNSUPPORTED;
	}
	/* The enclosing shape's ceiling: an arm belongs to it, and asking the
	 * build's number here while `struct_extent` asked the schema's would be
	 * two bounds on one walk -- which is how a bound acquires a public entry
	 * point that restarts it (26.112).
	 *
	 * `>` for `struct_extent`'s reason, and it has to be the SAME word: the
	 * two guard one walk, so a `>=` here refuses one level before the walk
	 * does. Measured on a schema recursing through an arm, where this
	 * walker stopped at eight nested structs and the other five took
	 * nine. */
	if (depth > depth_ceiling(image, shape)) {
		return SITU_WALK_UNSUPPORTED;
	}

	const uint32_t selects = u32_at(rows + 16);
	if (selects == SITU_WALK_NONE) {
		return SITU_WALK_UNSUPPORTED;	/* no discriminant in this image */
	}

	/* A discriminant the frame does not reach reads as ZERO. That is the
	 * four backends' rule and not a choice made here -- their generated
	 * getter carries the guard and says why: "Its offset is a sum of lengths
	 * the message chose, and the frame does not reach it. `validate` reports
	 * such a message." So the switch runs on 0, no case matches, and the
	 * default arm answers, which is the same thing the `*out = 0u` at the
	 * foot of this function already says about a discriminant naming no arm.
	 *
	 * Both walkers refused instead, and one unreachable discriminant made
	 * the whole enclosing struct unmeasurable: `struct_extent` sums
	 * `size_bits`, so json's `member.held` came back `ok=0` where all four
	 * backends answer `ok=1 extent=0`. Only `SITU_WALK_BOUNDS` is absorbed
	 * -- every other code from here is a real refusal. */
	uint64_t value = 0u;
	situ_walk_err err;
	if (selects == SITU_WALK_REMAINING) {
		err = remaining_at(image, message, len, shape, index, depth, &value);
	} else if ((selects & SITU_WALK_PROGRAM) != 0u) {
		err = read_deep(image, message, len, shape, selects, depth + 1u,
		                &value);
	} else {
		int run = 0;

		err = run_word(image, message, len, shape, selects, &value, &run);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (!run) {
			/* As an expression reads it: digits that are none are zero
			 * here and `validate`'s to refuse, where the strict reader
			 * left a chunk with a broken size line no extent at all
			 * (26.1404). */
			walk_ctx ctx  = {image, message, len, shape, depth + 1u};
			int64_t  held = 0;

			err   = ctx_load(&ctx, SITU_WALK_ASK_VALUE, selects, 0, &held);
			value = (uint64_t)held;
		}
	}
	if (err == SITU_WALK_BOUNDS) {
		value = 0u;
	} else if (err != SITU_WALK_OK) {
		return err;
	}

	uint32_t fallback = SITU_WALK_NONE;
	for (uint32_t i = 0u; i < count; i++) {
		const uint8_t *row    = rows + i * image->arm_stride;
		const uint32_t chosen = u32_at(row + 4);
		const int64_t  when   = i64_at(row + 8);
		const uint8_t  flags  = row[20];

		if ((flags & ARM_ERROR) != 0u) {
			/* `case X: error` has no bytes (26.1911), where `default:
			 * error` selects nothing. */
			if ((flags & ARM_DEFAULT) == 0u && (uint64_t)when == value) {
				*out     = SITU_WALK_NONE;
				*refused = 1;
				return SITU_WALK_OK;
			}
			continue;
		}
		if ((flags & ARM_DEFAULT) != 0u) {
			fallback = chosen;
			continue;
		}
		if ((uint64_t)when == value) {
			*out = chosen;
			return SITU_WALK_OK;
		}
	}

	*out = fallback;
	return SITU_WALK_OK;
}

/* The version a member came with, 0 where it names none. */
static uint16_t member_since(const situ_walk_image *image, uint32_t index)
{
	return u16_at(image->placements
	              + index * image->placement_stride + 44u);
}

/* Whether the arm a variant chose carries `[since]` and this message's
 * version predates it. Such an arm is ABSENT and frames as no bytes, the
 * copyright holder's answer to the versioned arm (26.947); `validate`
 * already treated it as nothing to check (26.424). A version that cannot
 * be read yet leaves the arm counted, the longer answer, as `absent_tail`
 * does for a member. `walk._arm_predates`. */
static int arm_predates(const situ_walk_image *image, const uint8_t *message,
                        uint32_t len, uint32_t shape, uint32_t chosen)
{
	const uint16_t since = u16_at(image->placements
	                              + chosen * image->placement_stride + 44u);
	uint32_t       carries = SITU_WALK_NONE;
	uint64_t       version = 0u;

	if (since == 0u) {
		return 0;
	}
	for (uint32_t v = 0u; v < image->version_count; v++) {
		const uint8_t *row = image->versions + v * image->version_stride;
		if (u32_at(row) == shape) {
			carries = u32_at(row + 4);
			break;
		}
	}
	if (carries == SITU_WALK_NONE
	    || situ_walk_read(image, message, len, shape, carries, &version)
	       != SITU_WALK_OK) {
		return 0;
	}
	return version < (uint64_t)since;
}

static situ_walk_err variant_bits(const situ_walk_image *image,
                                  const uint8_t *message, uint32_t len,
                                  uint32_t shape, uint32_t index,
                                  uint32_t depth, uint32_t *out)
{
	uint32_t      chosen  = SITU_WALK_NONE;
	int           refused = 0;
	situ_walk_err err     = variant_arm(image, message, len, shape, index,
	                                    depth, &chosen, &refused);

	if (err != SITU_WALK_OK) {
		return err;
	}
	if (chosen != SITU_WALK_NONE
	    && !arm_predates(image, message, len, shape, chosen)) {
		return arm_bits(image, message, len, shape, index, chosen, depth,
		                out);
	}
	*out = 0u;
	if (chosen != SITU_WALK_NONE) {
		return SITU_WALK_OK;
	}
	/* Every arm of one size: the variant's whatever it selects, and every
	 * backend places what follows by it (26.1832). */
	situ_walk_placement held;

	err = situ_walk_placement_at(image, index, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if ((held.flags & SITU_WALK_SIZE_FIXED) != 0u) {
		*out = held.size_bits;
		return SITU_WALK_OK;
	}
	/* A bare `default: opaque` selects no member and holds the rest of the
	 * frame, as `default: u8 rest[remaining]` does (26.1593). So does an arm
	 * that is `error` where what is left chooses it: a struct that is a member
	 * has a frame of its own length, and chose by 0 there (26.2040). */
	uint32_t       count = 0u;
	const uint8_t *rows  = arm_rows(image, index, &count);

	for (uint32_t i = 0u; rows != NULL && i < count; i++) {
		const uint8_t *row = rows + i * image->arm_stride;

		if (u32_at(row + 16) == SITU_WALK_REMAINING
		                || (!refused
		                    && (row[20] & (ARM_DEFAULT | ARM_ERROR))
		                       == ARM_DEFAULT
		                    && u32_at(row + 4) == SITU_WALK_NONE)) {
			const uint32_t room = len > 0x1fffffffu ? 0xffffffffu
			                                        : len * 8u;
			uint32_t       off  = 0u;

			err = offset_bits_deep(image, message, len, shape, index,
			                       depth, &off);
			if (err != SITU_WALK_OK) {
				return err;
			}
			*out = off >= room ? 0u : room - off;
			break;
		}
	}
	return SITU_WALK_OK;
}

/* The alignment a variant's chosen arm pads to, zero where it does not.
 * `walk._chosen_pad`. */
static situ_walk_err chosen_pad(const situ_walk_image *image,
                                const uint8_t *message, uint32_t len,
                                uint32_t shape, uint32_t index,
                                uint32_t depth, uint32_t *out)
{
	uint32_t            arms   = 0u;
	uint32_t            chosen = SITU_WALK_NONE;
	int                 refused = 0;
	situ_walk_placement arm;

	*out = 0u;
	if (arm_rows(image, index, &arms) == NULL || arms == 0u) {
		return SITU_WALK_OK;
	}
	situ_walk_err err = variant_arm(image, message, len, shape, index, depth,
	                                &chosen, &refused);
	if (err != SITU_WALK_OK || chosen == SITU_WALK_NONE) {
		return err;
	}
	err = situ_walk_placement_at(image, chosen, &arm);
	if (err == SITU_WALK_OK) {
		*out = arm.pad_to;
	}
	return err;
}

/* -- `while` runs -------------------------------------------------------- */


/* Whether some versions lack the member, or an arm of it. `walk._versioned`. */
static int versioned(const situ_walk_image *image, uint32_t index)
{
	uint32_t       arms = 0u;
	const uint8_t *rows = arm_rows(image, index, &arms);
	int            held = u16_at(image->placements
	                             + index * image->placement_stride + 44u) != 0u;

	for (uint32_t i = 0u; !held && rows != NULL && i < arms; i++) {
		const uint32_t chosen = u32_at(rows + i * image->arm_stride + 4u);

		held = chosen < image->placement_count
		       && u16_at(image->placements
		                 + chosen * image->placement_stride + 44u) != 0u;
	}
	return held;
}

/* How many bytes one instance of a struct occupies, from its own bytes.
 *
 * A fixed struct answers from the image; anything else is the sum of what its
 * members turn out to be, which is what makes a run of them walkable rather
 * than indexable. A located member contributes nothing -- it says where it is
 * and joins no chain.
 *
 * Zero is an answer rather than a refusal. A `name` whose first label does not
 * fit holds no labels and is zero bytes long. The guard against a zero extent
 * belongs where it stops something, which is the walk below. */
/* Whether member `first + i` is a `[since]` member this message lacks, in
 * a tail of versioned members (26.766). 19.4: "v1 is three bytes, v3 is
 * nine" -- and `struct_extent` summed every member, as every backend's
 * `required` did, so a version-1 message measured as a version-3 one. Only
 * where every member from this one on is versioned, so nothing left out
 * was still to be placed past it; and a version that cannot be read yet
 * leaves the member counted, the longer answer. */
static int absent_tail(const situ_walk_image *image, const uint8_t *message,
                       uint32_t len, uint32_t shape, uint32_t first,
                       uint32_t i, uint32_t count)
{
	const uint16_t since = u16_at(image->placements
	                              + (first + i) * image->placement_stride
	                              + 44u);
	if (since == 0u) {
		return 0;
	}
	for (uint32_t j = i; j < count; j++) {
		if (!versioned(image, first + j)) {
			return 0;
		}
	}
	uint32_t carries = SITU_WALK_NONE;
	for (uint32_t v = 0u; v < image->version_count; v++) {
		const uint8_t *row = image->versions + v * image->version_stride;
		if (u32_at(row) == shape) {
			carries = u32_at(row + 4);
			break;
		}
	}
	uint64_t version = 0u;
	if (carries == SITU_WALK_NONE
	    || situ_walk_read(image, message, len, shape, carries, &version)
	       != SITU_WALK_OK) {
		return 0;
	}
	return version < (uint64_t)since;
}

/* `image_kind`: a region is 3, from the packer's `field 0, reserved 1,
 * marker 2, region 3`. */
#define KIND_REGION 3u

/* BOUNDS where the length a message declares is past the `[size = N]` its
 * member is pinned to, and where the frame does not hold all N, filled or
 * not: `walk.within_pin` (26.1380, 26.1417). */
static situ_walk_err within_pin(const situ_walk_image *image,
                                const uint8_t *message, uint32_t len,
                                uint32_t shape, uint32_t index,
                                uint32_t depth,
                                const situ_walk_placement *held)
{
	uint32_t      rows  = 0u;
	uint32_t      at    = 0u;
	int64_t       count = 0;
	situ_walk_err err;

	if ((held->flags & SITU_WALK_PINNED) == 0u
	                || held->size_max_bits == SITU_WALK_NONE
	                || held->size_code == SITU_WALK_NONE
	                || held->element_bits == SITU_WALK_NONE
	                || held->element_bits == 0u
	                || arm_rows(image, index, &rows) != NULL
	                || size_code_is_bytes(image, held->size_code)) {
		return SITU_WALK_OK;
	}

	if (held->located_code == SITU_WALK_NONE) {
		err = offset_bits_deep(image, message, len, shape, index, depth,
		                       &at);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (((uint64_t)at + held->size_max_bits + 7u) / 8u > len) {
			return SITU_WALK_BOUNDS;
		}
	}

	walk_ctx  ctx    = {image, message, len, shape, depth};
	walk_from anchor = {image, message, len, shape, index, depth};

	err = eval_lazy(image, held->size_code, length_load, &ctx,
	                remaining_from_member, &anchor, 0, 0, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* Divided, for a count whose product would wrap. */
	return count > 0 && (uint64_t)count
	                    > held->size_max_bits / held->element_bits
	       ? SITU_WALK_BOUNDS : SITU_WALK_OK;
}

/* What a member adds to where the next one starts: what it measures, or all
 * of the `[size = N]` it is pinned to, however little of it the message
 * fills (26.1380). `walk.span_bits` is this. */
static uint32_t spanned(const situ_walk_image *image, uint32_t index,
                        const situ_walk_placement *held, uint32_t wide)
{
	uint32_t rows = 0u;

	if ((held->flags & SITU_WALK_PINNED) == 0u
	                || held->size_max_bits == SITU_WALK_NONE
	                || held->size_code == SITU_WALK_NONE
	                || held->size_max_bits <= wide
	                || arm_rows(image, index, &rows) != NULL) {
		return wide;
	}
	return held->size_max_bits;
}

static situ_walk_err struct_extent(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t depth,
                                   uint32_t *out)
{
	if (shape >= image->struct_count) {
		return SITU_WALK_BOUNDS;
	}
	if (depth > depth_ceiling(image, shape)) {
		/* The schema's number where it has one, this build's otherwise --
		 * and refused by name rather than answered short.
		 *
		 * `>` and not `>=`: `depth` counts EDGES, the root being 0, which
		 * is what the generated `nesting` counts and what `[depth = N]`
		 * states -- the four backends' `validate` refuses `nesting > N`.
		 * With `>=` this walker followed N structs where they follow
		 * N + 1. */
		return SITU_WALK_UNSUPPORTED;
	}

	const uint8_t *entry = image->structs + shape * image->struct_stride;
	uint32_t       first = 0u;
	uint32_t       count = 0u;
	situ_walk_err  err   = situ_walk_members(image, shape, &first, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* Byte 8 of an `image_struct` is its own fixed size in bits, and
	 * SITU_WALK_NONE where it has none. */
	const uint32_t fixed = u32_at(entry + 8);
	if (fixed != SITU_WALK_NONE) {
		*out = (fixed + 7u) / 8u;
		return SITU_WALK_OK;
	}

	/* Each member measured once, by whichever of this loop and the offset
	 * of a member behind it asks first. */
	if (image->sizes != NULL) {
		image->sizes->message = message;
		image->sizes->len     = len;
		image->sizes->shape   = shape;
		image->sizes->first   = first;
		image->sizes->known   = 0u;
	}

	uint32_t total = 0u;
	for (uint32_t i = 0u; i < count; i++) {
		situ_walk_placement held;
		err = situ_walk_placement_at(image, first + i, &held);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (held.located_code != SITU_WALK_NONE) {
			continue;
		}
		if (absent_tail(image, message, len, shape, first, i, count)) {
			continue;
		}

		/* `depth` counts LEVELS OF STRUCT, not hops through this file.
		 * Since 0054 it is compared against a number the schema wrote
		 * down, so what it counts has to be what the schema was counting:
		 * measuring a member of THIS struct stays at this level, and only
		 * a descent into another instance -- the nested member below, the
		 * two run walks, `validate` -- spends one.
		 *
		 * It read `depth + 1u`, which cost a level here and another on the
		 * way back into `struct_extent`, so a struct level cost two and
		 * `[limit = 8]` bought four. `walk.py` spent one, and the two
		 * walkers disagreed about the schema's own number -- which is the
		 * whole of what 0054 added. Found by walking a counted run in both
		 * and comparing where each stopped.
		 *
		 * The variant hop in `variant_bits` still spends one, and is left
		 * spending it: an arm is measured within this struct, so it is the
		 * same kind of hop as this one, but nothing bounds a malformed
		 * image whose arms select each other except the counter. It costs
		 * a level in a shape no schema here has and refuses a loop in an
		 * image no packer here writes. */
		uint32_t wide = 0u;
		err = size_bits_deep(image, message, len, shape, first + i,
		                     depth, &wide);
		if (err != SITU_WALK_OK) {
			return err;
		}
		wide = spanned(image, first + i, &held, wide);
		if (wide > 0xffffffffu - total) {
			return SITU_WALK_BOUNDS;
		}
		total += wide;
	}

	*out = (total + 7u) / 8u;
	/* A run to the frame's end stops at a record the frame cuts, and a
	 * view as long as the run hid the record from `validate`: the backends
	 * take the frame (26.907), and the walkers took the sum until
	 * 26.1376. */
	if (*out < len && (u32_at(entry + 12) & STRUCT_TO_THE_END) != 0u) {
		*out = len;
	}
	return SITU_WALK_OK;
}

/* How many elements a `while` run holds, and how many bytes they occupy.
 *
 * THE LOOP STOPS FOUR WAYS, and two of them are independent of the message:
 *
 *   - `count` reaches the cap, which is the schema's `max` or 0xFFFF. A
 *     ceiling that does not depend on the bytes at all.
 *   - `at` reaches the frame. Every iteration advances `at` by at least one
 *     byte, because a zero extent breaks below, so this alone bounds the
 *     loop by the length of the message.
 *   - an element does not fit, or measures zero. An element whose bytes the
 *     frame does not hold is not a short element, it is not an element --
 *     every backend answers zero for netlink's first attribute, which
 *     declares a length past the end of the buffer. And a record whose
 *     members are all delimited and all empty occupies nothing, which is
 *     invariant 24's denial of service rather than a wrong answer.
 *   - the predicate is false, which is the construct's own reason to stop.
 *
 * The predicate is asked about the element *just parsed*, which is the whole
 * difference from `until`: `until` asks about the position before an element
 * and `while` about the one behind it.
 */
static situ_walk_err while_walk(const situ_walk_image *image,
                                const uint8_t *message, uint32_t len,
                                uint32_t shape, uint32_t index,
                                uint32_t depth, uint32_t *count,
                                uint32_t *bytes, int *ended)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (held.repeat_code == SITU_WALK_NONE
	                || held.type_struct == SITU_WALK_NONE) {
		return SITU_WALK_UNSUPPORTED;	/* not a `while` run */
	}
	/* What the run hands each element (0068): one binding, the same
	 * values for every element. */
	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image elements;
	err = child_binding(image, message, len, shape, index, depth,
	                    held.type_struct, handed, &elements);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* The ELEMENT's ceiling, because that is what the walk descends into --
	 * a `while` run of a recursive struct is bounded by what that struct
	 * declares, not by what the struct holding the run declares. */
	if (depth > depth_ceiling(image, held.type_struct)) {
		return SITU_WALK_UNSUPPORTED;
	}

	/* The predicate below asks about the element just measured, so it keeps
	 * what measuring it found rather than measuring it again (26.909). */
	walk_sizes sizes;

	hold_sizes(&elements, &sizes, held.type_struct);

	uint32_t start = 0u;
	err = offset_bits_deep(image, message, len, shape, index, depth,
	                       &start);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (start % 8u) {
		return SITU_WALK_UNSUPPORTED;
	}
	start /= 8u;
	if (start > len) {
		return SITU_WALK_BOUNDS;
	}

	const uint32_t cap = (held.repeat_cap != 0u) ? held.repeat_cap : 0xffffu;
	uint32_t       at  = start;
	uint32_t       n   = 0u;
	const element_run run = elements_of(image, message, len, shape, index,
	                                    depth, held.type_struct, handed);

	while (n < cap && at < len) {
		uint32_t extent = 0u;
		err = hand_element(&run, n, &elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
		err = struct_extent(&elements, message + at, len - at,
		                    held.type_struct, depth + 1u, &extent);
		/* Two different things wear one error here, and folding them
		 * together is how a walk answers a wrong length confidently. "This
		 * build cannot measure that element" is a limit of the walker and
		 * has to propagate: absorbing it would report the run as ending
		 * where the measurement stopped, which is a short extent that reads
		 * exactly like a right one. Anything else is the data running out,
		 * and the elements that fit still count. */
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK) {
			break;
		}
		if (extent == 0u || extent > len - at) {
			break;
		}

		n  += 1u;
		at += extent;

		/* The predicate reads the element just parsed, so the context is
		 * that element's frame rather than this struct's, and it descends
		 * one level -- which is what the depth has to say for the bound to
		 * mean anything. */
		const uint8_t *from = message + at - extent;
		const uint32_t left = len - at + extent;

		walk_ctx ctx  = {&elements, from, left, held.type_struct, depth + 1u};
		int64_t  more = 0;
		/* `left` frames the element, so the predicate can read the element's
		 * own fields. `remaining` is a different quantity: a `while` is a
		 * post-condition, so it is what is left AFTER the element, which is
		 * `len - at` now that `at` has advanced. Passing `left` for both made
		 * this take one element more than the four compiled backends and the
		 * dissector -- on a 40-byte frame, four eight-byte elements where the
		 * others take three, swallowing the two members after the run. */
		err = situ_walk_eval(image, held.repeat_code, length_load, &ctx,
		                     (int64_t)(len - at), &more);
		if (err == SITU_WALK_OK && more == 0) {
			*ended = 1;
		}
		if (err != SITU_WALK_OK || more == 0) {
			break;
		}
	}

	if (n >= cap) {
		*ended = 1;
	}
	*count = n;
	*bytes = at - start;
	return SITU_WALK_OK;
}

/* Which of a run's terminators stands at `at`, as its width, or zero. The
 * first in table order, as `walk._record_run_walk` asks; one that would run
 * past the frame does not stand there. */
static uint32_t terminator_at(const situ_walk_image *image,
                              const uint8_t *rules, uint32_t alts,
                              const uint8_t *message, uint32_t len,
                              uint32_t at)
{
	const uint32_t stride = image->delimiter_stride;
	uint32_t       found  = 0u;

	/* The longest standing here, as a byte scan takes it (26.930). */
	for (uint32_t d = 0u; d < alts; d++) {
		const uint8_t *row  = rules + (size_t)d * stride;
		const uint32_t wide = row[16];

		if (wide <= len - at && wide > found
		    && delimiter_at(message + at, row + 18, wide)) {
			found = wide;
		}
	}
	return found;
}

/* The lead in front of an element of a struct, where its first member has
 * one: the bytes a run's terminator is looked for past (26.995). The
 * terminator ends the run where an element's own bytes would begin, so the
 * whitespace before `)` is the lead of an element that turned out to be the
 * terminator. `element_lead` in the generator, `ahead` in `walk.py`. */
static uint32_t element_lead(const situ_walk_image *image, uint32_t type,
                             const uint8_t *message, uint32_t len,
                             uint32_t at)
{
	if (type >= image->struct_count) {
		return 0u;
	}
	const uint8_t *row = image->structs + (size_t)type * image->struct_stride;

	if (u32_at(row + 4) == 0u) {
		return 0u;
	}
	return lead_bytes(image, message, len, u32_at(row), at);
}

/* Whether a check row requires the terminator, which says, beside a
 * consumed one, that the frame may not end the run: below, after the check
 * kinds it reads. */
static int must_be_terminated_at(const situ_walk_image *image, uint32_t index);

/* Where the elements of a run that starts at `at` end, whose delimiter rows
 * are `rules`, and its terminator: N bytes on for `until D max N`, as a scan
 * does (26.2048), and otherwise with the frame. */
static uint32_t run_end(const uint8_t *rules, uint32_t at, uint32_t len)
{
	const uint32_t cap = rules == NULL ? SITU_WALK_NONE
	                                   : u32_at(rules + 12);

	return cap < len - at ? at + cap : len;
}

/* A run of records that ENDS at a terminator, `T x[] until "D"` (8.6.3):
 * how many records it holds and how far it reaches.
 *
 * `size_bits_deep` had no branch for one and measured it as ONE record --
 * the nested-struct branch, reached because the record carries no count
 * and no size program -- so a member after the run was placed at the
 * wrong offset and a frame cutting it short validated clean here, while
 * the four backends and `walk.py` refused it (26.787).
 *
 * `walk._record_run_walk` line for line, which is held to the generated C:
 * the terminator only terminates where an element would start, a
 * zero-extent element or one past the frame ends the run, and the
 * terminator is counted where it stands. */
static situ_walk_err record_run_walk(const situ_walk_image *image,
                                     const uint8_t *message, uint32_t len,
                                     uint32_t shape, uint32_t index,
                                     uint32_t depth, uint32_t *count,
                                     uint32_t *bytes, uint32_t *took)
{
	situ_walk_placement held;
	const uint8_t      *rules = NULL;
	uint32_t            alts  = 0u;
	uint32_t            room  = 0u;
	int                 consumed_out = 1;
	situ_walk_err       err   = situ_walk_placement_at(image, index, &held);

	if (err != SITU_WALK_OK) {
		return err;
	}
	delimiter_span(image, index, &rules, &alts);
	if (held.type_struct == SITU_WALK_NONE || rules == NULL) {
		return SITU_WALK_UNSUPPORTED;	/* not a run of records */
	}
	/* What the run hands each element (0068): one binding, the same
	 * values for every element. */
	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image elements;
	err = child_binding(image, message, len, shape, index, depth,
	                    held.type_struct, handed, &elements);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (depth > depth_ceiling(image, held.type_struct)) {
		return SITU_WALK_UNSUPPORTED;
	}
	for (uint32_t d = 0u; d < alts; d++) {
		const uint32_t wide = rules[(size_t)d * image->delimiter_stride + 16];

		if (wide == 0u || wide > DELIMITER_MAX) {
			return SITU_WALK_MALFORMED;
		}
	}
	/* The generated C's guard, `record_simple`: the terminator's own room
	 * where one terminator must stand there, and otherwise the frame's end,
	 * so an element shorter than a `before` or `| end` terminator in the
	 * frame's last bytes is still the run's (26.930). */
	{
		const int consumed = rules[17] != 0u;
		const int open_end = !consumed
		                     || !must_be_terminated_at(image, index);

		room = (alts == 1u && (!open_end || rules[16] == 1u))
		       ? rules[16] : 1u;
		consumed_out = consumed;
	}

	uint32_t start = 0u;
	err = offset_bits_deep(image, message, len, shape, index, depth,
	                       &start);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (start % 8u) {
		return SITU_WALK_UNSUPPORTED;
	}
	start /= 8u;
	if (start > len) {
		return SITU_WALK_BOUNDS;
	}

	uint32_t at = start;
	uint32_t n  = 0u;

	err = arm_limit(image, message, len, shape, index, depth, start, &len);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* `at + room <= len`, the generated C's guard: below it there is no
	 * room for the terminator to stand, so there is nothing to ask. */
	walk_sizes sizes;

	hold_sizes(&elements, &sizes, held.type_struct);

	const element_run run = elements_of(image, message, len, shape, index,
	                                    depth, held.type_struct, handed);
	const uint32_t    end = run_end(rules, at, len);

	while (room <= end - at) {
		uint32_t       extent = 0u;
		const uint32_t past   = element_lead(image, held.type_struct,
		                                     message, len, at);

		if (terminator_at(image, rules, alts, message, end, at + past)
		    != 0u) {
			at += past;
			break;
		}
		err = hand_element(&run, n, &elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
		err = struct_extent(&elements, message + at, len - at,
		                    held.type_struct, depth + 1u, &extent);
		/* `while_walk`'s two errors, for its reasons: this build being
		 * unable to measure the record travels, and anything else is the
		 * data running out. */
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || extent == 0u || extent > end - at) {
			break;
		}
		at += extent;
		n  += 1u;
	}

	*count = n;
	*took  = terminator_at(image, rules, alts, message, end, at);
	/* `before` leaves the terminator to the next member; whether it stood
	 * there is still the run's answer. */
	*bytes = (at - start) + (consumed_out ? *took : 0u);
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_size_bits(const situ_walk_image *image,
                                  const uint8_t *message, uint32_t len,
                                  uint32_t shape, uint32_t index,
                                  uint32_t *out)
{
	return size_bits_deep(image, message, len, shape, index, 0u, out);
}

/* The binding the member at `index` hands its child (decision 0068).
 *
 * A copy of `image` whose arguments are the child's, each computed by the
 * row's program over the PARENT -- the frame this walk is in -- and stored
 * at the ordinal the child declares it at, so `argument_of` reads it as it
 * reads a caller's. A member with no rows gets `image` unchanged: its child
 * takes nothing, and a parent's own arguments never travel down, which
 * `argument_of`'s shape check already holds.
 *
 * `values` is the caller's, sized `SITU_WALK_ARGUMENTS_MAX`; a child taking
 * more is UNSUPPORTED rather than truncated. */

/* Whether a parent hands the member at `index` any arguments (0068). An
 * element that takes parameters is validatable only where it does. */
static int argument_rows(const situ_walk_image *image, uint32_t index)
{
	for (uint32_t i = 0u; i < image->argument_count; i++) {
		if (u32_at(image->arguments + i * image->argument_stride) == index) {
			return 1;
		}
	}
	return 0;
}

/* A handed value, held to what its parameter can hold (26.904). The range is
 * proved by reading a `[min]` or a `[max]`, which are checks, so a message
 * that breaks one arrives here out of range. Every reader holds it there: the
 * child is empty and `validate` refuses the message for the broken rule. */
static situ_walk_err held_to_parameter(const situ_walk_image *image,
                                       uint32_t parameter, int64_t *value,
                                       int past)
{
	situ_walk_placement member;
	const situ_walk_err err = situ_walk_placement_at(image, parameter, &member);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* Past INT64_MAX, a value stays itself only in the 64 unsigned bits that
	 * hold it: `argument_of` hands those out and `loaded_big` knows them
	 * (26.1931). Anywhere else it is past the most there is. */
	if (past && !(member.size_bits == 64u
	              && (member.flags & SITU_WALK_SIGNED) == 0u)) {
		*value = INT64_MAX;
	}
	if (member.size_bits >= 64u || member.size_bits == 0u) {
		return SITU_WALK_OK;
	}
	/* In unsigned arithmetic: `(int64_t)1 << 63` for a 63-bit member is
	 * undefined, and cppcheck found it (26.956). Half the room is
	 * `1 << (bits - 1)`, which fits for every width below 64. */
	const int      is_signed = (member.flags & SITU_WALK_SIGNED) != 0u;
	const uint64_t half      = (uint64_t)1 << (member.size_bits - 1u);
	const int64_t  lo        = is_signed ? -(int64_t)half : 0;
	const int64_t  hi        = is_signed ? (int64_t)(half - 1u)
	                                     : (int64_t)(half * 2u - 1u);
	if (*value < lo) {
		*value = lo;
	} else if (*value > hi) {
		*value = hi;
	}
	return SITU_WALK_OK;
}

static situ_walk_err bind_child(const situ_walk_image *image,
                                const uint8_t *message, uint32_t len,
                                uint32_t shape, uint32_t index,
                                uint32_t depth, uint32_t child, uint32_t nth,
                                int64_t *values, situ_walk_image *out)
{
	uint32_t i;
	uint32_t held  = 0u;
	int      any   = 0;
	int      unset = 0;

	*out = *image;
	out->sizes = NULL;
	for (i = 0u; i < image->argument_count; i++) {
		const uint8_t *row = image->arguments + i * image->argument_stride;
		if (u32_at(row) != index) {
			continue;
		}
		if (!any) {
			situ_walk_err err = parameters_of(image, child,
			                                  SITU_WALK_NONE, &held, NULL);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (held > SITU_WALK_ARGUMENTS_MAX) {
				return SITU_WALK_UNSUPPORTED;
			}
			any = 1;
		}
		if (nth == SITU_WALK_NONE
		    && (u32_at(row + 12) & ARGUMENT_BY_INDEX) != 0u) {
			unset = 1;
			continue;
		}

		uint32_t count   = 0u;
		uint32_t ordinal = SITU_WALK_NONE;
		situ_walk_err err = parameters_of(image, child, u32_at(row + 4),
		                                  &count, &ordinal);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (ordinal == SITU_WALK_NONE || ordinal >= held) {
			return SITU_WALK_MALFORMED;
		}

		element_ctx ctx    = {{image, message, len, shape, depth}, nth};
		walk_from   anchor = {image, message, len, shape, index, depth};
		int         past   = 0;
		err = eval_parts(image, u32_at(row + 8), element_load, &ctx,
		                 remaining_from_member, &anchor, 0, 0, NULL, 0u,
		                 &values[ordinal], &past);
		if (err != SITU_WALK_OK) {
			return err;
		}
		err = held_to_parameter(image, u32_at(row + 4), &values[ordinal],
		                        past);
		if (err != SITU_WALK_OK) {
			return err;
		}
	}
	if (any) {
		out->args      = unset ? NULL : values;
		out->arg_count = unset ? 0u : held;
		out->arg_shape = child;
	}
	return SITU_WALK_OK;
}

/* What a member hands its struct. A run whose elements are each handed their
 * own index's gets a binding with no arguments, which refuses to be read:
 * `hand_element` fills it in. */
static situ_walk_err child_binding(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t index,
                                   uint32_t depth, uint32_t child,
                                   int64_t *values, situ_walk_image *out)
{
	return bind_child(image, message, len, shape, index, depth, child,
	                  SITU_WALK_NONE, values, out);
}

/* A run whose elements are walked: what `child_binding` was asked, and what
 * the run's rows say of its elements (26.1897). */
static element_run elements_of(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index, uint32_t depth,
                               uint32_t child, int64_t *values)
{
	element_run run = {image, message, len, shape, index, depth, child, 0u,
	                   values};

	for (uint32_t i = 0u; i < image->argument_count; i++) {
		const uint8_t *row = image->arguments + i * image->argument_stride;

		if (u32_at(row) == index) {
			run.says |= u32_at(row + 12);
		}
	}
	return run;
}

/* `elements` as element `nth` of the run is handed it. What it had measured
 * goes: one of no bytes stands where the next does, and is not it. */
static situ_walk_err hand_element(const element_run *run, uint32_t nth,
                                  situ_walk_image *elements)
{
	if ((run->says & ARGUMENT_BY_INDEX) == 0u) {
		return SITU_WALK_OK;
	}

	walk_sizes         *sizes = elements->sizes;
	const situ_walk_err err   = bind_child(run->image, run->message, run->len,
	                                       run->shape, run->index, run->depth,
	                                       run->child, nth, run->values,
	                                       elements);

	elements->sizes = sizes;
	if (sizes != NULL) {
		sizes->message = NULL;
	}
	return err;
}

/* Whether an element may start at `at`: before the frame's end, or on it
 * where one of no bytes may stand there. */
static int element_starts(const element_run *run, uint32_t at)
{
	return at < run->len
	       || (at == run->len && (run->says & ARGUMENT_PASSES) != 0u);
}

/* Whether a walk goes on past element `nth` of no bytes. */
static int passes_empty(const element_run *run, uint32_t nth)
{
	return (run->says & ARGUMENT_PASSES) != 0u
	       && (uint64_t)nth < (uint64_t)run->len * 8u + RUN_EMPTIES;
}

/* How many bits a member occupies, its lead included.
 *
 * The SPAN rather than the size, because this is what the offset chain sums:
 * a member's whitespace is part of what it occupies even though it is no
 * part of what it holds. `content_bits_deep` is the member alone, and that
 * is what a value read takes its width from. */
static situ_walk_err member_bits(const situ_walk_image *image,
                                 const uint8_t *message, uint32_t len,
                                 uint32_t shape, uint32_t index,
                                 uint32_t depth, uint32_t *out)
{
	uint32_t content = 0u;
	uint32_t chain   = 0u;
	situ_walk_placement first;
	situ_walk_err err = situ_walk_placement_at(image, index, &first);

	if (err != SITU_WALK_OK) {
		return err;
	}
	/* A PARAMETER occupies nothing at all (decision 0050). The caller
	 * supplies it, the message does not carry it, so the member after it
	 * begins exactly where it began.
	 *
	 * Before everything, because the row still carries `size_bits` -- the
	 * width of the argument, not of anything in the frame -- and the chain
	 * below sums this function. Falling through would put `u8 body[n]` one
	 * byte late and read `tail` off the end of a five-byte message, which
	 * is the defect the construct was refused for until now. */
	if ((first.text_flags & SITU_WALK_PARAMETER) != 0u) {
		*out = 0u;
		return SITU_WALK_OK;
	}

	/* A PEEKED member is read at the cursor and not spent (0057), so its
	 * span is its lead and nothing else: `content` stays zero and the
	 * whitespace handling below adds what is in front of it. The lead is
	 * still the discriminant's -- nobody else owns the bytes before it.
	 *
	 * The content is not merely discarded but never asked for, which is
	 * what `walk.py` does: measuring an arm's worth of bytes to throw the
	 * number away can fail where the span cannot. */
	const int peeked = (first.text_flags & SITU_WALK_PEEK) != 0u;

	if (!peeked) {
		err = content_bits_deep(image, message, len, shape, index, depth,
		                        &content);
		if (err != SITU_WALK_OK) {
			return err;
		}
	}
	if (table_row(image->skips, image->skip_count, image->skip_stride,
	              index) == NULL) {
		*out = content;
		return SITU_WALK_OK;
	}

	err = chain_bits_deep(image, message, len, shape, index, depth, &chain);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (chain % 8u != 0u) {
		*out = content;
		return SITU_WALK_OK;
	}

	const uint32_t lead = lead_bytes(image, message, len, index, chain / 8u);

	if (lead > (0xffffffffu - content) / 8u) {
		return SITU_WALK_BOUNDS;
	}
	*out = content + lead * 8u;
	return SITU_WALK_OK;
}

static situ_walk_err size_bits_deep(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t depth, uint32_t *out)
{
	walk_sizes *held = image->sizes;

	if (held == NULL || held->message != message || held->len != len
	                || held->shape != shape || index < held->first
	                || index - held->first >= WALK_SIZES_MAX) {
		return member_bits(image, message, len, shape, index, depth, out);
	}

	const uint32_t at  = index - held->first;
	const uint32_t bit = (uint32_t)1 << at;

	if ((held->known & bit) != 0u) {
		*out = held->bits[at];
		return SITU_WALK_OK;
	}

	const situ_walk_err err = member_bits(image, message, len, shape, index,
	                                      depth, out);
	if (err == SITU_WALK_OK) {
		held->bits[at] = *out;
		held->known   |= bit;
	}
	return err;
}

static situ_walk_err tlv_walk(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t index, int policed,
                              uint32_t depth, uint32_t *out,
                              situ_walk_err *stop, uint32_t *ended);

static situ_walk_err content_bits_deep(const situ_walk_image *image,
                                       const uint8_t *message, uint32_t len,
                                       uint32_t shape, uint32_t index,
                                       uint32_t depth, uint32_t *out)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* A `tlv` region that names its `end` reaches through its end tag, as
	 * the four backends' `_len` measures it; a walk stopping anywhere else
	 * reaches the frame's end (26.1261). */
	{
		const uint8_t *row = table_row(image->tlvs, image->tlv_count_,
		                               image->tlv_stride, index);
		if (row != NULL && image->tlv_stride >= TLV_END_READS
		                && (row[4] & TLV_HAS_END) != 0u) {
			uint32_t       from  = 0u;
			uint32_t       items = 0u;
			uint32_t       ended = 0u;
			situ_walk_err  stop  = SITU_WALK_OK;

			err = situ_walk_offset_bits(image, message, len, shape, index,
			                            &from);
			if (err != SITU_WALK_OK) {
				return err;
			}
			err = tlv_walk(image, message, len, shape, index, 0, depth,
			               &items, &stop, &ended);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (from / 8u > len) {
				*out = 0u;
			} else {
				*out = ((ended != 0u ? ended : len) - from / 8u) * 8u;
			}
			return SITU_WALK_OK;
		}
	}

	/* `pad_to(n)`: align_up(offset, n) - offset, in bits (decision 0043).
	 * The offset is the sum of what precedes this pad, which offset_bits
	 * already knows. */
	if (held.pad_to != 0u) {
		uint32_t off  = 0u;
		const uint32_t unit = (uint32_t)held.pad_to * 8u;

		/* `depth` carried, not restarted through the public entry point
		 * (26.112): a cycle through here ran to the end of the stack with
		 * the ceiling never asked (26.901). */
		err = offset_bits_deep(image, message, len, shape, index, depth + 1u,
		                       &off);
		if (err != SITU_WALK_OK) {
			return err;
		}
		/* Clamped to the frame, as `walk.py` has it: a pad past the end is as
		 * many bytes as are there (26.578), and this measured a run's last
		 * element past the frame where the other five read it (26.928). */
		const uint64_t aligned = (((uint64_t)off + unit - 1u) / unit) * unit;
		const uint64_t room    = (uint64_t)len * 8u;

		/* Not at a static offset, where the pad is the size the layout
		 * gives it and a frame short of it is BOUNDS (26.1142). */
		if ((held.flags & SITU_WALK_OFFSET_KNOWN) != 0u) {
			*out = (uint32_t)(aligned - off);
			return SITU_WALK_OK;
		}
		*out = (aligned < room ? (uint32_t)aligned
		        : room > off ? (uint32_t)room : off) - off;
		return SITU_WALK_OK;
	}

	/* An `indexed` region is its offset table: `count` entries, the
	 * elements living past it at offsets the table gives, as every
	 * backend's extent has it. Its row names the ELEMENT type, so the
	 * nested-struct branch below measured it as one element, and a struct
	 * holding one was refused BOUNDS one member down where all four
	 * accept it. */
	{
		const uint8_t *table = table_row(image->indexes, image->index_count,
		                                 image->index_stride, index);
		if (table != NULL) {
			const uint32_t entry_bits = u32_at(table + 4);
			const uint32_t count_code = u32_at(table + 8);
			uint32_t       from       = 0u;
			int64_t        count      = 0;
			if (entry_bits == SITU_WALK_NONE
			                || count_code == SITU_WALK_NONE) {
				return SITU_WALK_UNSUPPORTED;
			}
			err = offset_bits_deep(image, message, len, shape, index,
			                       depth + 1u, &from);
			if (err != SITU_WALK_OK) {
				return err;
			}
			from /= 8u;
			walk_ctx ctx = {image, message, len, shape, depth};
			err = situ_walk_eval(image, count_code, length_load, &ctx,
			                     (int64_t)(from < len ? len - from : 0u),
			                     &count);
			if (err != SITU_WALK_OK) {
				return err;
			}
			/* Negative reads as none and an overflow saturates (14.2b);
			 * a table no 32-bit extent holds is past any frame. */
			if (count < 0) {
				count = 0;
			}
			if ((uint64_t)count * entry_bits > 0xFFFFFFFFu) {
				return SITU_WALK_BOUNDS;
			}
			*out = (uint32_t)count * entry_bits;
			return SITU_WALK_OK;
		}
	}

	/* A variant's extent is the arm the discriminant selects. Before the
	 * branches below, as `walk.py` has it: an arm is not a member of the
	 * struct holding the variant, and asking the chain to place one walks
	 * back into the variant whose extent is that arm's. */
	{
		uint32_t arms = 0u;
		/* ...unless it states its size, which the program below answers
		 * whichever arm is there (26.1040). */
		if (held.size_code == SITU_WALK_NONE
		    && arm_rows(image, index, &arms) != NULL && arms > 0u) {
			return variant_bits(image, message, len, shape, index, depth,
			                    out);
		}
	}

	/* A `while` run's extent is however far the walk got. Falling through to
	 * the record's `size_bits` gives the *minimum* -- one element -- so a
	 * struct holding one measured a byte where it held two. */
	if (held.repeat_code != SITU_WALK_NONE) {
		if (held.type_struct == SITU_WALK_NONE) {
			return SITU_WALK_UNSUPPORTED;	/* a variant arm, not a run */
		}
		uint32_t count = 0u;
		uint32_t bytes = 0u;
		int      ended = 0;
		err = while_walk(image, message, len, shape, index, depth,
		                 &count, &bytes, &ended);
		if (err != SITU_WALK_OK) {
			return err;
		}
		*out = bytes * 8u;
		return SITU_WALK_OK;
	}

	/* And a run of records a terminator ends, which fell through to the
	 * nested-struct branch below and was measured as one record (26.787). */
	if (held.type_struct != SITU_WALK_NONE
	    && delimiter_rules(image, index) != NULL) {
		uint32_t count = 0u;
		uint32_t bytes = 0u;
		uint32_t took = 0u;
		err = record_run_walk(image, message, len, shape, index, depth,
		                      &count, &bytes, &took);
		if (err != SITU_WALK_OK) {
			return err;
		}
		*out = bytes * 8u;
		return SITU_WALK_OK;
	}

	/* A varint's width is in its own bytes. The record's `size_bits` is a
	 * lower bound, and taking it would place everything after one at the
	 * wrong offset. */
	if (varint_rules(image, index) != NULL) {
		/* Inside a coded or sealed region those bytes are the codec's
		 * output, so the width is in the plaintext and not here: the four
		 * decline the region's extent and all placed after it (26.570),
		 * and reading the groups out of ciphertext held a tag to a length
		 * no sender wrote (26.1737). */
		const uint8_t *row = region_row(image, index);
		if (row != NULL && u32_at(row + 8) != SITU_WALK_NONE) {
			return SITU_WALK_UNSUPPORTED;
		}
		uint32_t at = 0u;
		err = offset_bits_deep(image, message, len, shape, index, depth,
		                       &at);
		if (err != SITU_WALK_OK) {
			return err;
		}
		/* A RUN of them is the sum of its elements' own lengths. Without
		 * this the branch below answered ONE element for `uvar v[n]` and
		 * every member after the run was placed on top of it -- this
		 * walker's half of 26.683, and it agreed with the four backends
		 * only because all six readers were wrong the same way. The
		 * bare `[remaining]` form is walked too: it fell through to ONE
		 * varint while all four declined it (26.742). */
		if (held.array_count != SITU_WALK_NONE
		    || held.size_code != SITU_WALK_NONE) {
			return varint_run_bits(image, message, len, shape, index,
			                       depth, at / 8u, out, NULL, NULL);
		}
		uint32_t consumed = 0u;
		uint64_t value    = 0u;
		err = situ_walk_varint(image, message, len, index, at / 8u,
		                       &consumed, &value);
		if (err == SITU_WALK_BOUNDS) {
			/* A truncated one is zero bytes wide, not a refusal: that is
			 * what the generated `_len` answers, and it keeps every offset
			 * derived from it inside the frame. Refusing here dropped every
			 * member after a varint whose last byte never arrived, out of a
			 * struct four backends read to the end. The *value* still
			 * refuses -- two readers, as for a text number. */
			*out = 0u;
			return SITU_WALK_OK;
		}
		if (err != SITU_WALK_OK) {
			return err;
		}
		*out = consumed * 8u;
		return SITU_WALK_OK;
	}

	/* A delimited member ends where its delimiter starts, and the *member*
	 * ends where the delimiter does -- or the member after it would begin on
	 * the terminator. Where the delimiter is absent there is none to add and
	 * the member reaches as far as it got. `type_struct` separates the two
	 * uses of `until`: this is a member ending at the first occurrence
	 * anywhere, not a run of records checked at each element boundary.
	 *
	 * Taking the record's `size_bits` instead gives the *delimiter's* width
	 * -- a true lower bound, and the one number that is not the answer -- so
	 * a `u16` after `verb[] until " "` was read at offset 1. */
	/* A text number's width is its digits, not its value's. `decimal u32
	 * n[4]` is four bytes holding one number, and the sized-run branch below
	 * reads `[4]` as four 32-bit elements and answers sixteen -- which is
	 * what put `edges`' `text_driver` tail twelve bytes past where every
	 * backend places it, in the Python walker, and was invisible here
	 * because the solver hands a member after a fixed-width text number a
	 * constant offset. The delimited form is measured by its scan below;
	 * this is the fixed-width one, whose digit count the image carries. */
	if (held.radix != 0u && held.radix_digits != 0u
	                && delimiter_rules(image, index) == NULL) {
		*out = (uint32_t)held.radix_digits * 8u;
		return SITU_WALK_OK;
	}

	const uint8_t *delim = (held.type_struct == SITU_WALK_NONE)
	                     ? delimiter_rules(image, index) : NULL;
	if (delim != NULL) {
		const int consumed = delim[17] != 0u;

		uint32_t at = 0u;
		err = offset_bits_deep(image, message, len, shape, index, depth,
		                       &at);
		if (err != SITU_WALK_OK) {
			return err;
		}

		uint32_t content    = 0u;
		uint32_t took       = 0u;
		int      terminated = 0;
		err = arm_scan(image, message, len, shape, index, depth, at / 8u,
		               &content, &terminated, &took);
		if (err != SITU_WALK_OK) {
			return err;
		}

		/* `took` and not the row's own width: with several alternatives
		 * there is no such thing as "the delimiter's length", and which
		 * row a binary search happened to land on is not the one that
		 * matched.
		 *
		 * And nothing at all for `before`: a separator belongs to neither
		 * side, so the member ends where the scan stopped and the
		 * delimiter is the next member's first byte. */
		*out = (content + (terminated && consumed ? took : 0u)) * 8u;
		return SITU_WALK_OK;
	}

	if (held.size_code == SITU_WALK_NONE) {
		/* A member typed as a variable-length struct carries no length
		 * program, because its extent is the sum of its own members and
		 * only `struct_extent` knows it. Falling straight through to
		 * `held.size_bits` answers the MINIMUM: dnsname's `qname` came
		 * out one byte where the four backends and `walk.py` all say
		 * seventeen, and `qtype` was then read at byte 1 -- comfortably
		 * inside a frame it does not reach, so this walker reported a
		 * value and called the message well-formed. `walk.py` records
		 * that as a fault it had and fixed; this one still had it.
		 *
		 * A member of THIS struct, and the test comes first: an arm is
		 * not one, and placing an arm walks the variant it belongs to,
		 * whose extent is that arm's, and the two recur. */
		uint32_t first = 0u;
		uint32_t count = 0u;

		err = situ_walk_members(image, shape, &first, &count);
		if (err != SITU_WALK_OK) {
			return err;
		}

		if (held.type_struct != SITU_WALK_NONE
		                && index >= first && index - first < count
		                && held.type_struct < image->struct_count) {
			const uint8_t *inner = image->structs
			                       + held.type_struct * image->struct_stride;

			if (u32_at(inner + 8) == SITU_WALK_NONE) {
				/* Variable, so it has to be measured. Where the image
				 * says it cannot be, no backend places what follows
				 * either, and the minimum is not a better guess than
				 * refusing. */
				if ((u32_at(inner + 12) & STRUCT_MEASURABLE) == 0u) {
					return SITU_WALK_UNSUPPORTED;
				}

				uint32_t at = 0u;
				err = offset_bits_deep(image, message, len, shape, index,
				                       depth, &at);
				if (err != SITU_WALK_OK) {
					return err;
				}
				at /= 8u;
				if (at > len) {
					return SITU_WALK_BOUNDS;
				}

				int64_t          values[SITU_WALK_ARGUMENTS_MAX];
				situ_walk_image  bound;
				err = child_binding(image, message, len, shape, index,
				                    depth, held.type_struct, values,
				                    &bound);
				if (err != SITU_WALK_OK) {
					return err;
				}

				walk_sizes sizes;

				hold_sizes(&bound, &sizes, held.type_struct);
				uint32_t extent = 0u;
				err = struct_extent(&bound, message + at, len - at,
				                    held.type_struct, depth + 1u, &extent);
				if (err != SITU_WALK_OK) {
					return err;
				}
				*out = extent * 8u;
				return SITU_WALK_OK;
			}
		}

		*out = held.size_bits;
		return SITU_WALK_OK;
	}

	/* A sized run: the program answers a count of elements, and the
	 * element width is what each costs -- except where the elements have no
	 * common width, which is the walk below. */

	/* `remaining` means "to the end of the frame *from here*", not the
	 * frame's whole length. Passing the latter made every `[remaining]` run
	 * as long as the buffer rather than as long as what is left of it --
	 * the mistake `walk.py` records sqlite and ipv6ext catching, 44 against
	 * C's 37 and 38 against 46, and this walker made it again from a clean
	 * start. The member's own offset is what the word is relative to. */
	walk_ctx  ctx    = {image, message, len, shape, depth};
	walk_from anchor = {image, message, len, shape, index, depth};
	int64_t   count  = 0;
	err = eval_lazy(image, held.size_code, length_load, &ctx,
	                remaining_from_member, &anchor, 0, 0, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* Negative reads as zero (14.2b), which is what every other
	 * description does: the generated C spells it `situ_nonneg_u32`, and
	 * `walk.py` clamps with `min(max(count, 0), ...)` under a comment
	 * saying the clamp is there "to agree with the three backends that do
	 * rather than for its own sake". This refused instead, so `tcp`'s
	 * `options[(data_offset - 5) * 4]` -- whose own schema comment says a
	 * negative "reads as zero rather than as a length" -- came back BOUNDS
	 * here and 0 in the other five, and the members after it went with it
	 * (26.270).
	 *
	 * The overflow arm above is left refusing rather than saturating. A
	 * count that large is a declared length no frame holds, the four
	 * backends clamp it to what is left in the view rather than to a
	 * number, and matching that is a wider change than this one -- so it
	 * stays a refusal and is recorded as the half still apart. */
	if (count < 0) {
		count = 0;
	}

	/* A counted run of VARIABLE-length elements. The count says how many,
	 * each element says how long it is, and there is no stride to multiply
	 * -- so the width below is wrong by exactly the factor the elements
	 * vary by, and this refused rather than guess.
	 *
	 * The refusal outlived its reason. `walk.py` records the same one and
	 * the premise it rested on: "no backend emits a span for one, so
	 * nothing after such a run is placed by anybody". That stopped being
	 * true when `classify` and `is_counted_run` were reconciled, all five
	 * descriptions began emitting the span, and `walk.py` started walking
	 * it (26.267). This walker kept refusing, so the one shape a recursive
	 * struct most naturally takes -- `node children[count]` -- was walkable
	 * in Python and UNSUPPORTED here.
	 *
	 * The loop is `while_walk`'s, minus the predicate, and it stops the
	 * same four ways: the count runs out, the frame does, an element
	 * measures zero and would not advance, or one measures more than the
	 * frame holds and was never an element. And UNSUPPORTED propagates
	 * where everything else breaks, for `while_walk`'s reason: "this build
	 * cannot measure that element" reported as a short run is a wrong
	 * length that reads exactly like a right one, and the depth ceiling
	 * arrives wearing precisely that error. */
	if (held.element_bits == SITU_WALK_NONE) {
		if (held.type_struct == SITU_WALK_NONE) {
			/* Neither a record nor an element of known width, which is
			 * what a REGION looks like from here: `coded body(doubling)
			 * { ... }` has a size program and no elements at all, so
			 * the program answers BYTES rather than a count of
			 * anything. `walk.py` has always read it that way -- its
			 * element defaults to `BITS_PER_BYTE` where neither field
			 * says otherwise -- and this refused instead, so five of
			 * `edges`' regions were walkable there and unanswerable
			 * here.
			 *
			 * The default is what makes the two agree, not a guess
			 * about the member: a program whose value is a byte count
			 * times one byte is that byte count. */
			held.element_bits = 8u;
		} else {
			/* The one path that needs the member's own byte offset, and
			 * so the one that takes it. Above, `remaining` is a thunk the
			 * size program may never call; here the walk has to start
			 * somewhere, so the offset is asked for where it is used
			 * rather than before the program that usually does not want
			 * it (26.585). */
			uint32_t from = 0u;
			uint32_t at;
			int64_t  i;

			err = offset_bits_deep(image, message, len, shape, index,
			                       depth, &from);
			if (err != SITU_WALK_OK) {
				return err;
			}
			from /= 8u;
			if (from > len) {
				return SITU_WALK_BOUNDS;
			}
			at = from;

			int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
			situ_walk_image elements;
			err = child_binding(image, message, len, shape, index, depth,
			                    held.type_struct, handed, &elements);
			if (err != SITU_WALK_OK) {
				return err;
			}
			walk_sizes sizes;

			hold_sizes(&elements, &sizes, held.type_struct);
			const element_run run = elements_of(image, message, len, shape,
			                                    index, depth,
			                                    held.type_struct, handed);
			for (i = 0; i < count && element_starts(&run, at); i++) {
				uint32_t extent = 0u;
				err = hand_element(&run, (uint32_t)i, &elements);
				if (err != SITU_WALK_OK) {
					return err;
				}
				err = struct_extent(&elements, message + at, len - at,
				                    held.type_struct, depth + 1u,
				                    &extent);
				if (err == SITU_WALK_UNSUPPORTED) {
					return err;
				}
				if (err != SITU_WALK_OK) {
					break;
				}
				if (extent > len - at
				    || (extent == 0u && !passes_empty(&run, (uint32_t)i))) {
					break;
				}
				at += extent;
			}

			*out = (at - from) * 8u;
			return SITU_WALK_OK;
		}
	}

	/* A bare `x[remaining]` counts bytes, whatever its elements are: times
	 * a wider element it passed the end, and the frame cut it back to the
	 * right answer until the variant was what ended it (26.1425). */
	if (size_code_is_bytes(image, held.size_code)) {
		held.element_bits = 8u;
	}
	if (held.element_bits != 0u
	    && (uint64_t)count > 0xffffffffu / held.element_bits) {
		return SITU_WALK_BOUNDS;
	}

	uint32_t width = (uint32_t)count * held.element_bits;

	/* Values of no whole byte, counted by the message: what follows starts
	 * on a byte, so the last one is filled up (26.1837). */
	if (held.element_bits % 8u != 0u && held.array_count == SITU_WALK_NONE) {
		if (width > 0xffffffffu - 7u) {
			return SITU_WALK_BOUNDS;
		}
		width = (width + 7u) / 8u * 8u;
	}

	/* Clamped to a pin and to nothing else. `[size = N]` makes the member
	 * hold N bytes whatever the length field says, which is what the four
	 * backends clamp their accessors to (decision 0039). Clamping to every
	 * maximum instead disagrees with C, which clamps to what is left in the
	 * view rather than to a declared bound. */
	if ((held.flags & SITU_WALK_PINNED) != 0u
	    && held.size_max_bits != SITU_WALK_NONE
	    && width > held.size_max_bits) {
		width = held.size_max_bits;
	}

	*out = width;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_offset_bits(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t *out)
{
	return offset_bits_deep(image, message, len, shape, index, 0u, out);
}

/* Where a member starts: the chain, and then past its lead.
 *
 * Two functions because they are two facts. `chain_bits_deep` is the sum of
 * what precedes the member, which is where its whitespace begins; this is
 * where the member itself does, and it is what every read is measured from.
 * The lead is bytes, so a chain that does not land on a byte boundary has
 * none to add -- a bit-packed member is never given one, and asking would
 * mean reading a byte that is half somebody else's. */
static situ_walk_err offset_bits_deep(const situ_walk_image *image,
                                      const uint8_t *message, uint32_t len,
                                      uint32_t shape, uint32_t index,
                                      uint32_t depth, uint32_t *out)
{
	uint32_t chain = 0u;
	situ_walk_err err = chain_bits_deep(image, message, len, shape, index,
	                                    depth, &chain);
	if (err != SITU_WALK_OK) {
		return err;
	}

	if (chain % 8u == 0u) {
		const uint32_t lead = lead_bytes(image, message, len, index,
		                                 chain / 8u);
		if (lead > (0xffffffffu - chain) / 8u) {
			return SITU_WALK_BOUNDS;
		}
		chain += lead * 8u;
	}

	*out = chain;
	return SITU_WALK_OK;
}

/* Every term SATURATES at the frame, which is `situ_advance_u32`'s rule
 * in `runtime/situ.h` spelled in bits: `at + min(by, limit - at)`. The
 * generated backends compute an offset chain that way, and 26.27 says
 * why -- a term is a length the message chose, so `offset + by` running
 * past a short frame is a pointer no reader downstream can check.
 *
 * Both walkers summed without a cap, which agreed with each other and
 * with nobody else: on a truncated frame they produced an offset past
 * the end and refused the read behind it, where the four backends place
 * the member at the limit, take a zero-length sub-view and answer
 * `ok=1 extent=0`. `validate` is what calls such a message malformed,
 * and a measurement is not the place to decide it.
 *
 * `room` is the frame in bits. `len` is bytes remaining from this
 * struct's base -- every nested walk rebases `message + at, len - at` --
 * so a long buffer would overflow the multiply, and saturating there is
 * the same answer a 512 MB frame would give anyway. */
static situ_walk_err chain_sum(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index, uint32_t depth,
                               uint32_t first, uint32_t count, uint32_t *out)
{
	situ_walk_err err;
	const uint32_t room  = len > 0x1fffffffu ? 0xffffffffu : len * 8u;
	uint32_t       total = 0u;

	for (uint32_t i = 0u; i < count; i++) {
		const uint32_t before = first + i;
		if (before == index) {
			*out = total;
			return SITU_WALK_OK;
		}

		/* An arm starts where its variant does, and is no member of the
		 * struct, so a sum looking for it ran off the end and answered
		 * "not a member". Wherever an arm's offset was written down that
		 * never mattered; behind a member the data sizes it is summed,
		 * and every arm read refused -- a text-number arm reported
		 * `digits` broken on a message the other five readers took
		 * (26.957). `walk.py` stops here and has since 26.909. */
		{
			uint32_t       arms = 0u;
			const uint8_t *rows = arm_rows(image, before, &arms);

			for (uint32_t a = 0u; rows != NULL && a < arms; a++) {
				if (u32_at(rows + a * image->arm_stride + 4u) == index) {
					*out = total;
					return SITU_WALK_OK;
				}
			}
		}

		situ_walk_placement earlier;
		err = situ_walk_placement_at(image, before, &earlier);
		if (err != SITU_WALK_OK) {
			return err;
		}
		/* A located member joins no offset chain: it says where it is. */
		if (earlier.located_code != SITU_WALK_NONE) {
			continue;
		}

		/* `pad_to(n)` advances the total to the next multiple, not by a
		 * fixed size (decision 0043). Clamped for the reason above, which
		 * is `situ_align_up_u32`'s own. */
		if (earlier.pad_to != 0u) {
			const uint32_t unit = (uint32_t)earlier.pad_to * 8u;
			const uint32_t rem  = total % unit;
			const uint32_t pad  = rem != 0u ? unit - rem : 0u;

			/* The distance to the next multiple rather than the multiple
			 * itself, so the add cannot wrap before the clamp sees it. */
			total = pad < room - total ? total + pad : room;
			continue;
		}

		/* A pad arm is the same step. Asked for its size it would ask for
		 * its variant's offset, which is this sum again (26.889): `walk.py`
		 * had this and here it was a cycle, on every radiotap message
		 * (26.901). */
		uint32_t arm_pad = 0u;
		err = chosen_pad(image, message, len, shape, before, depth, &arm_pad);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (arm_pad != 0u) {
			const uint32_t unit = arm_pad * 8u;
			const uint32_t rem  = total % unit;
			const uint32_t pad  = rem != 0u ? unit - rem : 0u;

			total = pad < room - total ? total + pad : room;
			continue;
		}

		uint32_t wide = 0u;
		err = size_bits_deep(image, message, len, shape, before, depth,
		                     &wide);
		if (err != SITU_WALK_OK) {
			return err;
		}
		wide  = spanned(image, before, &earlier, wide);
		total = wide < room - total ? total + wide : room;
	}

	return SITU_WALK_BOUNDS;	/* not a member of this struct */
}

/* `chain_sum` with somewhere to keep what its members measure. Its own
 * function, and kept out of line, because the binding is 528 bytes and only
 * the first entry to a frame wants it: a recursive walk holds its frames
 * already, and this is on no level of it. Inlined, `chain_bits_deep` grew by
 * that on every level. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static situ_walk_err chain_sum_held(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t depth, uint32_t first,
                                    uint32_t count, uint32_t *out)
{
	situ_walk_image bound = *image;
	walk_sizes      sizes;

	sizes.message = message;
	sizes.len     = len;
	sizes.shape   = shape;
	sizes.first   = first;
	sizes.known   = 0u;
	bound.sizes   = &sizes;
	return chain_sum(&bound, message, len, shape, index, depth, first, count,
	                 out);
}

/* Where a member inside a sealed region starts: the region, and what
 * precedes the member in it. Such a member is none of the struct's own, so
 * `chain_sum` ran off the end looking for it -- a keystore's `plaintext`,
 * behind a variant, was read by four backends and neither walker
 * (26.1373). Out of line, being on no level of a recursive walk. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static situ_walk_err inside_region(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t gate,
                                   uint32_t index, uint32_t depth,
                                   uint32_t *out)
{
	const uint32_t room  = len > 0x1fffffffu ? 0xffffffffu : len * 8u;
	uint32_t       total = 0u;
	situ_walk_err  err   = offset_bits_deep(image, message, len, shape, gate,
	                                        depth, &total);

	if (err != SITU_WALK_OK) {
		return err;
	}
	total = total < room ? total : room;
	for (uint32_t before = 0u; before < index; before++) {
		const uint8_t      *row = region_row(image, before);
		situ_walk_placement earlier;
		uint32_t            wide = 0u;

		if (before == gate || row == NULL || u32_at(row + 4) != gate) {
			continue;
		}
		/* A member of a struct or a variant in here, which is counted
		 * whole: beside its members a struct was counted twice
		 * (26.1834). */
		if ((row[12] & REGION_NESTED) != 0u) {
			continue;
		}
		/* An arm of a variant in here starts where the variant does, as
		 * in `chain_sum`: summed past it, every arm behind a member the
		 * data sizes was read from what follows the region (26.1832). */
		uint32_t       arms = 0u;
		const uint8_t *rows = arm_rows(image, before, &arms);

		for (uint32_t a = 0u; rows != NULL && a < arms; a++) {
			if (u32_at(rows + a * image->arm_stride + 4u) == index) {
				*out = total;
				return SITU_WALK_OK;
			}
		}
		err = situ_walk_placement_at(image, before, &earlier);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (earlier.located_code != SITU_WALK_NONE) {
			continue;
		}
		uint32_t aligned = earlier.pad_to;

		if (aligned == 0u) {
			err = chosen_pad(image, message, len, shape, before, depth,
			                 &aligned);
			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		if (aligned != 0u) {
			const uint32_t unit = aligned * 8u;
			const uint32_t rem  = total % unit;

			wide = rem != 0u ? unit - rem : 0u;
		} else {
			err = size_bits_deep(image, message, len, shape, before, depth,
			                     &wide);
			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		wide  = spanned(image, before, &earlier, wide);
		total = wide < room - total ? total + wide : room;
	}
	const uint8_t *asked = region_row(image, index);

	if (asked != NULL && (asked[12] & REGION_NESTED) != 0u) {
		return SITU_WALK_UNSUPPORTED;
	}
	*out = total;
	return SITU_WALK_OK;
}

static situ_walk_err chain_bits_deep(const situ_walk_image *image,
                                     const uint8_t *message, uint32_t len,
                                     uint32_t shape, uint32_t index,
                                     uint32_t depth, uint32_t *out)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* An unknown offset whose row carries a number is measured from the
	 * frame's end, and past the frame where the frame is shorter (26.905). */
	if ((held.flags & FLAG_OFFSET_KNOWN) == 0u
	                && held.offset_bits != SITU_WALK_NONE) {
		const uint32_t back = held.offset_bits / 8u;

		*out = (len >= back ? len - back : len) * 8u;
		return SITU_WALK_OK;
	}

	/* `at expr` says where the member is rather than joining the chain, so
	 * the program answers the offset outright. The loop below already knows
	 * to skip one when summing what comes before: a located member
	 * contributes nothing to the members after it, which is the whole of what
	 * separates it from an ordinary one. */
	if (held.located_code != SITU_WALK_NONE) {
		walk_ctx ctx = {image, message, len, shape, depth};
		int64_t  at  = 0;

		err = situ_walk_eval(image, held.located_code, ctx_load, &ctx,
		                     (int64_t)len, &at);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (at < 0 || (uint64_t)at > 0xffffffffu / 8u) {
			return SITU_WALK_BOUNDS;
		}
		*out = (uint32_t)at * 8u;
		return SITU_WALK_OK;
	}
	if ((held.flags & FLAG_OFFSET_KNOWN) != 0u
	                && held.offset_bits != SITU_WALK_NONE) {
		*out = held.offset_bits;
		return SITU_WALK_OK;
	}

	/* Sum what comes before. The loop is bounded by the struct's member
	 * count, which the image states, so this needs no guard of its own. */
	uint32_t first = 0u;
	uint32_t count = 0u;
	err = situ_walk_members(image, shape, &first, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (index < first || index - first >= count) {
		const uint8_t *row  = region_row(image, index);
		const uint32_t gate = row == NULL ? SITU_WALK_NONE : u32_at(row + 4);

		if (gate != SITU_WALK_NONE && gate != index) {
			return inside_region(image, message, len, shape, gate, index,
			                     depth, out);
		}
	}

	/* Held for the length of the sum, unless this frame is held already. Each
	 * length in it reads a field, which sums what is in front of that, so a
	 * read otherwise cost twice the member before it (26.918). */
	const walk_sizes *now = image->sizes;

	if (now != NULL && now->message == message && now->len == len
	                && now->shape == shape) {
		return chain_sum(image, message, len, shape, index, depth, first,
		                 count, out);
	}
	return chain_sum_held(image, message, len, shape, index, depth, first,
	                      count, out);
}

/* One value of `width_bits` bits at `start_bits`, in the member's own terms.
 *
 * Split out because an element of a run is the same read at a different
 * offset, and two spellings of "how do these bits become a number" is how a
 * backend and its own run accessor once disagreed. The width is a parameter
 * rather than the placement's, which is the whole of the difference: an
 * element is as wide as an element, and sign extension follows it.
 *
 * A bit-packed member is assembled a bit at a time, from whichever end
 * `bit_order` names. This refused every one of them instead, under a guard
 * testing ALIGNMENT and a comment arguing about DYNAMIC OFFSETS -- two
 * different claims, and the true one ("the solver will not place a
 * bit-packed field at a dynamic offset") does not license the test that was
 * written. So tcp's flags, dnsname's `u2 form`, and the same fields in
 * ipv4, dns, ntp, mqtt and rtc were all declined, and everything a variant
 * of theirs selects went with them (26.264).
 *
 * A bit at a time rather than a shifted block, because the block is not
 * always shiftable: 64 bits at a 7-bit offset touch nine bytes, and no
 * `uint64_t` holds them. `walk.py` assembles the block in arbitrary
 * precision and can; this cannot, and sixty-four iterations cost nothing in
 * a walker.
 *
 * Byte order is not consulted here and `walk.py` does not consult it
 * either: a bit-packed field is defined by where its bits sit, not by which
 * end its bytes start at. That is also why `endian native` -- refused for a
 * whole-byte read, the capture not recording which machine wrote it -- is
 * answerable for this one. */
/* `text_flags` bit 3: the value is packed decimal, a digit per nibble.
 * Above the read rather than beside `TEXT_CASE_INSENSITIVE` further down,
 * because the read is earlier in the file and one definition is the whole
 * point -- a second copy of what a flag means is how two readers of one
 * attribute start disagreeing. */
#define TEXT_BCD 8u

/* `text_flags` value 2 on a fixed-width text number: `[padded]` (26.948).
 * The same bit is `[trim]` on a delimited member, read with `trims` below;
 * wellformed refuses each attribute in the other's place, so one bit says
 * both. The digits stop at the first NUL or space and every byte
 * after them to the width must be one too -- `runtime/c/situ.h`'s
 * `situ_parse_uint_padded`, answered as a digit count. A field that is all
 * padding is zero, as there; a malformed padding answers UINT32_MAX. */
#define TEXT_PADDED 2u

/* Whether `[trim]` on member `index` removes `byte`: the member's own rows
 * where it has any, else space and tab -- the Python walk's `trim_span` and
 * the runtime's `situ_trim_start`, one rule (26.1137). */
static int trims(const situ_walk_image *image, uint32_t index, uint8_t byte)
{
	int      rows = 0;
	uint32_t i;

	for (i = 0u; image->whitespace != NULL && i < image->whitespace_count;
	     i++) {
		const uint8_t *row = image->whitespace
		                     + (size_t)i * image->whitespace_stride;
		if (u32_at(row) == index) {
			rows = 1;
			if (row[4] == byte) {
				return 1;
			}
		}
	}
	return !rows && (byte == (uint8_t)' ' || byte == (uint8_t)'\t');
}

static uint32_t padded_digits(const uint8_t *data, uint32_t len)
{
	uint32_t stop = 0u;
	uint32_t i;

	while (stop < len && data[stop] != 0u && data[stop] != (uint8_t)' ') {
		stop++;
	}
	for (i = stop; i < len; i++) {
		if (data[i] != 0u && data[i] != (uint8_t)' ') {
			return UINT32_MAX;
		}
	}
	return stop;
}
#define TEXT_SCALED 16u

static situ_walk_err read_at(const uint8_t *message, uint32_t len,
                             const situ_walk_placement *held,
                             uint32_t start_bits, uint32_t width_bits,
                             uint64_t *out)
{
	if (width_bits == 0u || width_bits > 64u) {
		return SITU_WALK_UNSUPPORTED;
	}
	if (start_bits > 0xffffffffu - width_bits) {
		return SITU_WALK_BOUNDS;
	}

	uint64_t value = 0u;

	if (start_bits % 8u || width_bits % 8u) {
		/* The last byte the value touches has to be in the frame. */
		/* In 64 bits: the guard above holds the sum to 32, and the
		 * rounding could still carry it over (26.1161). */
		const uint64_t last = ((uint64_t)start_bits + width_bits + 7u) / 8u;
		if (last > len) {
			return SITU_WALK_BOUNDS;
		}

		for (uint32_t k = 0u; k < width_bits; k++) {
			const uint32_t bit  = start_bits + k;
			const uint32_t byte = bit / 8u;
			uint32_t       got;

			if (held->bit_order == BIT_ORDER_LSB) {
				/* Earlier bits are the LESS significant ones, so the
				 * k-th bit of the value is the k-th bit up from the
				 * start, counted from each byte's low end. */
				got = ((uint32_t)message[byte] >> (bit % 8u)) & 1u;
				value |= (uint64_t)got << k;
			} else {
				got = ((uint32_t)message[byte] >> (7u - bit % 8u)) & 1u;
				value = (value << 1) | (uint64_t)got;
			}
		}
	} else {
		const uint32_t at    = start_bits / 8u;
		const uint32_t width = width_bits / 8u;
		if (at > len || width > len - at) {
			return SITU_WALK_BOUNDS;
		}

		if (held->endian == ENDIAN_LITTLE) {
			for (uint32_t i = width; i > 0u; i--) {
				value = (value << 8) | message[at + i - 1u];
			}
		} else if (held->endian == ENDIAN_BIG) {
			for (uint32_t i = 0u; i < width; i++) {
				value = (value << 8) | message[at + i];
			}
		} else if (width <= 1u) {
			/* One byte has no ends to put in an order, so neither
			 * `native` nor an unstated order decides anything here: both
			 * loops above produce `message[at]` for `width == 1`, and a
			 * zero-width read produces nothing either way.
			 *
			 * The refusal below is about a MULTI-byte read and its
			 * comment says so; it was written over a guard covering every
			 * width, which is 26.264's shape in the same function -- a
			 * justification for a narrow case above a guard for a wide
			 * one. It even names the other case where the question does
			 * not arise, the bit-packed read, and stops one short. */
			for (uint32_t i = 0u; i < width; i++) {
				value = (value << 8) | message[at + i];
			}
		} else {
			/* `native` has no answer a walker can give for a MULTI-byte
			 * read: the capture and the machine reading it are different
			 * machines. An unstated order here is a member no marker
			 * reached: `read_deep` writes a marker's answer into the row
			 * before it gets this far, so this declines rather than
			 * picking an end. A bit-packed read is answered above, and so
			 * is a single byte, where the question does not arise. */
			return SITU_WALK_UNSUPPORTED;
		}
	}


	/* Packed decimal, before the sign: `situ_bcd_decode` verbatim, which is
	 * what the four backends and `walk.py` do.
	 *
	 * This walker had no BCD at all -- it read a `bcd2 seconds` holding 0x3E
	 * as 62 where every other reader answers 44 -- and neither the verdict
	 * comparison nor the member comparison could see it: on the buffer that
	 * found it both walkers answered CONSTRAINT, one because 62 breaks
	 * `[max = 59]` and the other at a `must_be_zero` two members later. The
	 * identity comparison is what separated them.
	 *
	 * Including what it does with a nibble above nine: the runtime
	 * multiplies out whatever the nibbles hold, so `0x2F` at two digits is
	 * 35 rather than a refusal. 26.222 is the record of that argument being
	 * had and settled -- a fifth description inventing its own answer for
	 * malformed input is the defect, not the remedy. */
	if ((held->text_flags & TEXT_BCD) != 0u) {
		const uint32_t digits = held->radix_digits;
		uint64_t       packed = 0u;
		uint32_t       shift;

		for (shift = digits; shift > 0u; shift--) {
			packed = packed * 10u + ((value >> (4u * (shift - 1u))) & 0xFu);
		}
		value = packed;
	}

	if ((held->flags & FLAG_SIGNED) != 0u && width_bits < 64u) {
		const uint64_t sign = (uint64_t)1 << (width_bits - 1u);
		if (value & sign) {
			value |= ~(((uint64_t)1 << width_bits) - 1u);
		}
	}

	*out = value;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_read(const situ_walk_image *image,
                             const uint8_t *message, uint32_t len,
                             uint32_t shape, uint32_t index, uint64_t *out)
{
	return read_deep(image, message, len, shape, index, 0u, out);
}

/* The byte order a marker among this struct's members states, written into
 * the row being read: `walk.marker_order`, to the same rule. No marker in
 * scope is no answer, since a wrong order is silently wrong data. */
static situ_walk_err order_from_marker(const situ_walk_image *image,
                                       const uint8_t *message, uint32_t len,
                                       uint32_t shape,
                                       situ_walk_placement *held)
{
	uint32_t first = 0u;
	uint32_t count = 0u;
	situ_walk_err err = situ_walk_members(image, shape, &first, &count);

	if (err != SITU_WALK_OK) {
		return err;
	}
	for (uint32_t i = 0u; i < image->marker_count; i++) {
		const uint32_t at = u32_at(image->markers
		                           + i * image->marker_stride);
		uint32_t little   = 0u;

		if (at < first || at - first >= count) {
			continue;
		}
		err = situ_walk_marker(image, message, len, shape, at, &little);
		if (err != SITU_WALK_OK) {
			return err;
		}
		held->endian = little ? ENDIAN_LITTLE : ENDIAN_BIG;
		return SITU_WALK_OK;
	}
	return SITU_WALK_UNSUPPORTED;
}

/* Where a text number's digits are, in bytes: for the delimited form the
 * scan's content, its *span* carrying the delimiter and a delimiter being
 * no digit of any radix, and with `[trim]` the member's whitespace off both
 * ends, as the backends' `situ_trim_start` and `situ_trim_len` hand them --
 * parsed untrimmed, JSON's ` 1` was CONSTRAINT here where all four read 1
 * (26.1137). The read and `[minimal]` both ask it, as `walk.digits_of`
 * serves both there: the minimal check took the span, so a lone `0` before
 * its delimiter was two characters with a leading zero (26.1154). */
static situ_walk_err digit_span(const situ_walk_image *image,
                                const uint8_t *message, uint32_t len,
                                uint32_t shape, uint32_t index,
                                uint32_t depth, uint32_t *at_out,
                                uint32_t *width_out)
{
	situ_walk_placement held;
	uint32_t            at    = 0u;
	uint32_t            width = 0u;
	situ_walk_err       err = situ_walk_placement_at(image, index, &held);

	if (err != SITU_WALK_OK) {
		return err;
	}
	err = offset_bits_deep(image, message, len, shape, index, depth, &at);
	if (err != SITU_WALK_OK) {
		return err;
	}
	err = content_bits_deep(image, message, len, shape, index, depth, &width);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (at % 8u || width % 8u) {
		return SITU_WALK_UNSUPPORTED;
	}
	at /= 8u;
	width /= 8u;
	if (delimiter_rules(image, index) != NULL) {
		int      terminated = 0;
		uint32_t took       = 0u;
		err = arm_scan(image, message, len, shape, index, depth, at,
		               &width, &terminated, &took);
		if (err != SITU_WALK_OK) {
			return err;
		}
	}
	if (at > len || width > len - at) {
		return SITU_WALK_BOUNDS;
	}
	if ((held.text_flags & TEXT_PADDED) != 0u
	                && delimiter_rules(image, index) != NULL) {
		while (width > 0u && trims(image, index, message[at])) {
			at++;
			width--;
		}
		while (width > 0u && trims(image, index, message[at + width - 1u])) {
			width--;
		}
	}
	*at_out    = at;
	*width_out = width;
	return SITU_WALK_OK;
}

/* The bytes `[minimal]` asks about: a delimited member's digits, as
 * `digit_span` finds them, and any other member's whole span as before. */
/* Whether digits follow their spelling row (26.1166): the radix in the
 * low byte, and above it the rules -- 1 no leading zero, 2 no upper-case
 * digit, 4 no lower-case one -- where none means `[minimal]`'s, 1 | 2. A
 * row with no rules mirrors `situ_digits_minimal`, skipping a leading `-`;
 * one with them `situ_digits_spelled`, skipping a `-` or a `+`, so on `+07`
 * the walk names the check C names. */
static int spelled(const uint8_t *digits, uint32_t count, int64_t against,
                   int is_signed)
{
	const uint64_t row   = (uint64_t)against;
	const uint64_t radix = row & 0xFFu;
	const uint64_t rules = (row >> 8) != 0u ? row >> 8 : 3u;

	/* A `number` has no byte its value does not need (26.1983). */
	if (radix == RADIX_BYTES_HIGH || radix == RADIX_BYTES_LOW) {
		const uint32_t first  = count > 0u ? byte_from_top(digits, count,
		                                          (uint32_t)radix, 0u) : 1u;
		const uint32_t second = count > 1u ? byte_from_top(digits, count,
		                                          (uint32_t)radix, 1u) : 0u;
		const uint32_t top    = (first << 8) | second;

		if (!is_signed) {
			return first != 0u;
		}
		return count == 1u || (count > 1u && top >= 0x80u && top < 0xFF80u);
	}

	if (count > 0u && (digits[0] == (uint8_t)'-'
	                   || ((row >> 8) != 0u && digits[0] == (uint8_t)'+'))) {
		digits += 1;
		count  -= 1u;
	}
	if (count == 0u) {
		return 0;
	}
	/* A `0` is a leading zero only before another digit: a scaled `0.5`
	 * opens with the whole of its integer part (26.1205). */
	uint32_t next = 36u;

	if (count > 1u && digits[1] >= (uint8_t)'0' && digits[1] <= (uint8_t)'9') {
		next = (uint32_t)(digits[1] - (uint8_t)'0');
	} else if (count > 1u && (digits[1] | 0x20u) >= (uint8_t)'a'
	           && (digits[1] | 0x20u) <= (uint8_t)'z') {
		next = (uint32_t)((digits[1] | 0x20u) - (uint8_t)'a') + 10u;
	}
	if ((rules & 1u) != 0u && count > 1u && digits[0] == (uint8_t)'0'
	                && next < radix) {
		return 0;
	}
	for (uint32_t d = 0u; radix > 10u && d < count; d++) {
		if ((rules & 2u) != 0u && digits[d] >= (uint8_t)'A'
		                && digits[d] <= (uint8_t)'F') {
			return 0;
		}
		if ((rules & 4u) != 0u && digits[d] >= (uint8_t)'a'
		                && digits[d] <= (uint8_t)'f') {
			return 0;
		}
	}
	return 1;
}

static situ_walk_err minimal_digits(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t depth, const uint8_t **digits,
                                    uint32_t *count)
{
	uint32_t at = 0u;

	if (delimiter_rules(image, index) == NULL) {
		return situ_walk_bytes(image, message, len, shape, index, digits,
		                       count);
	}
	const situ_walk_err err = digit_span(image, message, len, shape, index,
	                                     depth, &at, count);
	if (err == SITU_WALK_OK) {
		*digits = message + at;
	}
	return err;
}

/* Where a member's bytes are read from: this struct's, or the message's for
 * one placed by `at`, whose offset is counted from there (9.8). A nested
 * struct's was read past the nested struct's own end, or not at all: its
 * frame is not the bound and its start is not the origin (26.1385).
 * `walk.frame_end` is the same. */
static void read_from(const situ_walk_image *image,
                      const situ_walk_placement *held,
                      const uint8_t **from, uint32_t *from_len)
{
	if (held->located_code != SITU_WALK_NONE && image->root != NULL) {
		*from     = image->root;
		*from_len = image->root_len;
	}
}

static situ_walk_err read_deep(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index,
                               uint32_t depth, uint64_t *out)
{
	/* An arm row's `selects` where no placement names the field (26.1393). */
	if ((index & SITU_WALK_PROGRAM) != 0u) {
		walk_ctx            ctx   = {image, message, len, shape, depth};
		int64_t             value = 0;
		const situ_walk_err read  = situ_walk_eval(image,
		                                           index & ~SITU_WALK_PROGRAM,
		                                           ctx_load, &ctx,
		                                           (int64_t)len, &value);
		*out = (uint64_t)value;
		return read;
	}

	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* An ARGUMENT, not bytes (decision 0050). First of everything, because
	 * every branch below reads the frame at this row's `offset_bits` -- and
	 * that offset is where the member AFTER this one begins. The answer
	 * would be that member's first byte under this member's name: a wrong
	 * value indistinguishable from a right one. */
	if ((held.text_flags & SITU_WALK_PARAMETER) != 0u) {
		return argument_of(image, shape, index, out);
	}

	/* A text number is digits, not bits, and it comes first for the same
	 * reason `traverse.classify` puts it before the array branch: `decimal
	 * u16 code[3]` is one number in three digits, so the run refusal below
	 * would decline it -- the right answer for the wrong reason, since its
	 * digit count is not a count of numbers. `validate` is where the declared
	 * domain is asked; this answers what the field holds. */
	if (held.radix != 0u) {
		uint32_t at    = 0u;
		uint32_t width = 0u;

		err = digit_span(image, message, len, shape, index, depth, &at,
		                 &width);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if ((held.text_flags & TEXT_SCALED) != 0u) {
			return parse_scaled(message + at, width,
			                    (held.flags & FLAG_SIGNED) != 0u, out);
		}
		if ((held.text_flags & TEXT_PADDED) != 0u
		                && delimiter_rules(image, index) == NULL) {
			width = padded_digits(message + at, width);
			if (width == UINT32_MAX) {
				return SITU_WALK_CONSTRAINT;
			}
			if (width == 0u) {
				*out = 0u;
				return SITU_WALK_OK;
			}
		}
		return parse_digits(message + at, width, held.radix,
		                    (held.flags & FLAG_SIGNED) != 0u, out);
	}

	/* A run has no single value, and neither does a member whose width the
	 * data decides. Declined explicitly: a number returned for one of those
	 * is a wrong answer that reads exactly like a right one. */
	if (held.size_code != SITU_WALK_NONE
	                || held.array_count != SITU_WALK_NONE
	                || held.repeat_code != SITU_WALK_NONE) {
		return SITU_WALK_UNSUPPORTED;
	}

	/* Nor does a variant: it is a shape the discriminant chooses, and the
	 * arm is what holds a value, through its own placement. This read the
	 * arm's first bytes as an integer -- CBOR's `any_array.form` over `80`
	 * answered 128 -- where `walk.read_scalar` refuses it by name (26.1149,
	 * found replaying this walker's own fuzz corpora against that one). */
	{
		uint32_t arms = 0u;

		if (arm_rows(image, index, &arms) != NULL) {
			return SITU_WALK_UNSUPPORTED;
		}
	}

	uint32_t offset = 0u;
	err = offset_bits_deep(image, message, len, shape, index, depth, &offset);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* A varint *is* a scalar, and its value is what it encodes rather than
	 * the bytes it is written in. The read below would take `size_bits`,
	 * which for a varint is the one-byte lower bound: `ac 02` answered 172
	 * where leb128 says 300, and a one-byte encoding answered correctly by
	 * coincidence, which is how this survived a differential. Decoding is
	 * what every compiled backend's `_get` does. */
	if (varint_rules(image, index) != NULL) {
		uint32_t consumed = 0u;
		if (offset % 8u) {
			return SITU_WALK_UNSUPPORTED;
		}
		err = situ_walk_varint(image, message, len, index, offset / 8u,
		                       &consumed, out);
		if (err != SITU_WALK_OK) {
			return err;
		}
		/* `minimal` is the GETTER's refusal, so it is asked here and not
		 * inside `situ_walk_varint`, which the width path shares. The raw
		 * groups rather than `*out`: the transform has been applied and
		 * the minimal length is a property of the encoding (26.687). */
		{
			uint64_t raw = 0u;
			uint32_t again = 0u;

			err = decode_varint(message, len, offset / 8u,
			                    varint_rules(image, index)[8],
			                    varint_rules(image, index)[9],
			                    (varint_rules(image, index)[10]
			                     & VARINT_BIG) != 0, &again, &raw);
			if (err != SITU_WALK_OK) {
				return err;
			}
			return varint_admissible(varint_rules(image, index), again,
			                         raw);
		}
	}

	/* A delimited member is a byte run whose end the data decides, so it has
	 * no more of a value than a counted run has. Reading `size_bits` gave the
	 * delimiter's width and answered `"GET "` as 0x47; the Python walker read
	 * the whole span and answered 1195725856. Both are the same mistake, and
	 * the answer to it is that neither is a number this returns. */
	if (held.type_struct == SITU_WALK_NONE
	                && delimiter_rules(image, index) != NULL) {
		return SITU_WALK_UNSUPPORTED;
	}

	/* **The width this message gives it, not the width the row claims.**
	 * `size_bits` is the row's own figure and for a member whose extent the
	 * message decides it is the MAXIMUM: `edges.blocked_arg.one` is a
	 * `negotiated(block = block)` whose row says 40 bits, and with
	 * `block = 0` and `kind` selecting the error arm it occupies 32. Reading
	 * 40 took a byte belonging to the member after it -- and at the end of a
	 * frame it would read past the frame, `read_at`'s bound being computed
	 * from the width handed to it.
	 *
	 * The same mistake as the delimited case above, which the comment there
	 * describes and which was answered for delimited members alone. This is
	 * the class rather than that case (26.837).
	 *
	 * `content_bits_deep` is what the text-number path already asks, and for
	 * an ordinary scalar it answers `size_bits`, so nothing else moves. */
	{
		uint32_t width = held.size_bits;

		err = content_bits_deep(image, message, len, shape, index, depth,
		                        &width);
		if (err != SITU_WALK_OK) {
			return err;
		}
		/* The marker itself reads big-endian, whatever it says: it is what
		 * decides the order, so it cannot be read in the one it is about.
		 * `walk._order` sends an unstated order to big for the same
		 * reason, and a struct that hands its marker to a member's
		 * `parameter magic order;` reads it here as the argument's value. */
		if (held.kind == 2u /* KIND_MARKER, below */) {
			held.endian = ENDIAN_BIG;
		}
		if ((held.flags & FLAG_MARKER_GOVERNED) != 0u) {
			err = order_from_marker(image, message, len, shape, &held);
			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		read_from(image, &held, &message, &len);
		return read_at(message, len, &held, offset, width, out);
	}
}

/* Whether a packed-decimal member's nibbles are all digits: `situ_bcd_valid`
 * over the STORED bits, which `read_at` decodes whatever they hold (26.222)
 * and so cannot report. The backends ask it in `validate`, after the
 * member's enum and before its bounds; neither walker did, so DS1307's
 * `year` holding 0xff was clean here while all four refused it (26.1138).
 * `*ok` is 1 for a member that is not packed decimal. */
static situ_walk_err bcd_stored_ok(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t index,
                                   uint32_t depth, int *ok)
{
	situ_walk_placement held;
	uint32_t            offset = 0u;
	uint32_t            width;
	uint64_t            stored = 0u;
	uint32_t            digit;
	situ_walk_err       err = situ_walk_placement_at(image, index, &held);

	*ok = 1;
	if (err != SITU_WALK_OK || (held.text_flags & TEXT_BCD) == 0u) {
		return err;
	}
	err = offset_bits_deep(image, message, len, shape, index, depth, &offset);
	if (err != SITU_WALK_OK) {
		return err;
	}
	width = held.size_bits;
	err = content_bits_deep(image, message, len, shape, index, depth, &width);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* One digit an element, which may start inside a byte (26.1837). */
	if ((held.array_count != SITU_WALK_NONE
	     || held.size_code != SITU_WALK_NONE)
	    && held.element_bits != SITU_WALK_NONE
	    && held.element_bits % 8u != 0u) {
		uint32_t many = 0u;

		err = situ_walk_count(image, message, len, shape, index, &many);
		held.text_flags = (uint8_t)(held.text_flags & ~TEXT_BCD);
		for (uint32_t one = 0u; err == SITU_WALK_OK && one < many; one++) {
			err = read_at(message, len, &held,
			              offset + one * held.element_bits,
			              held.element_bits, &stored);
			if (err == SITU_WALK_OK && stored > 9u) {
				*ok = 0;
			}
		}
		return err;
	}
	/* A run, every byte of it: `walk.bcd_valid`, which this is (26.1379). */
	if (held.array_count != SITU_WALK_NONE
	                || held.size_code != SITU_WALK_NONE) {
		uint32_t at   = offset / 8u;
		uint32_t span = 0u;

		if (held.size_code == SITU_WALK_NONE
		                && held.element_bits != SITU_WALK_NONE) {
			span = held.array_count * held.element_bits;
		} else {
			err = size_bits_deep(image, message, len, shape, index, depth,
			                     &span);
			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		/* One placed by `at` that the message does not hold states nothing
		 * of its digits, and its accessor refuses it (26.1842). */
		read_from(image, &held, &message, &len);
		if (held.located_code != SITU_WALK_NONE
		                && (at > len || span / 8u > len - at)) {
			return SITU_WALK_OK;
		}
		for (span /= 8u; span != 0u && at < len; span--, at++) {
			if ((message[at] >> 4) > 9u || (message[at] & 0xFu) > 9u) {
				*ok = 0;
			}
		}
		return SITU_WALK_OK;
	}
	held.text_flags = (uint8_t)(held.text_flags & ~TEXT_BCD);
	held.flags = (uint8_t)(held.flags & ~FLAG_SIGNED);
	read_from(image, &held, &message, &len);
	err = read_at(message, len, &held, offset, width, &stored);
	if (err != SITU_WALK_OK) {
		return err;
	}
	for (digit = 0u; digit < held.radix_digits && digit < 16u; digit++) {
		if (((stored >> (4u * digit)) & 0xFu) > 9u) {
			*ok = 0;
		}
	}
	return SITU_WALK_OK;
}

/* `situ_walk_eval` with a tag in scope, for a `tlv` selector. Declared here
 * because the counter below it is the only caller outside the evaluator. */
static situ_walk_err eval_tagged(const situ_walk_image *image, uint32_t at,
                                 situ_walk_load load, void *ctx,
                                 int64_t remaining, int have_tag, uint64_t tag,
                                 int64_t *out);
/* The same with the item's decoded parts in scope, for a region whose
 * parts are read on from after its tag (26.1262). */
static situ_walk_err eval_parted(const situ_walk_image *image, uint32_t at,
                                 situ_walk_load load, void *ctx,
                                 int64_t remaining, uint64_t tag,
                                 const int64_t *parts, uint32_t part_count,
                                 int64_t *out);

/* `image_tlv_rule.rule_kind` (9.5), this file's copy of a table `situc`
 * also holds. The walker imports nothing from the compiler (0026), so the
 * numbers are written twice on purpose. */
#define TLV_FIXED           0u
#define TLV_PREFIXED        1u
#define TLV_SELF_DELIMITING 2u
#define TLV_ERROR           3u
/* A size the tag's own parts give, carried as a program over `tag` with
 * the parts inlined -- so it runs on the evaluator the selector runs on
 * and needs no opcode of its own. */
#define TLV_COMPUTED        4u

/* The walk `situ_walk_tlv_count` and `validate` both read: how many items,
 * and in `*stop` why it ended short of the region's end -- SITU_WALK_BOUNDS
 * for an item the frame cuts short, SITU_WALK_CONSTRAINT for one no rule
 * admits, SITU_WALK_OK where it reached the end. The count stops at the
 * first and validate refuses on it; nothing asked the second, so
 * `example/protobuf` validated a cut varint and a wire type its own
 * schema declares an error, each as zero items (26.737). */
/* A value held to a struct (26.1167) is that struct's own validate. */
static situ_walk_err validate_deep(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t depth,
                                   situ_walk_err *verdict,
                                   situ_walk_why *why);

static situ_walk_err tlv_walk(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t index, int policed,
                              uint32_t depth, uint32_t *out,
                              situ_walk_err *stop, uint32_t *ended)
{
	const uint8_t *row = table_row(image->tlvs, image->tlv_count_,
	                               image->tlv_stride, index);
	const uint8_t *rules = table_row(image->tlv_rules, image->tlv_rule_count,
	                                 image->tlv_rule_stride, index);
	if (row == NULL || rules == NULL) {
		return SITU_WALK_UNSUPPORTED;
	}

	const uint32_t selector     = u32_at(row + 8);
	const uint32_t tag_bytes    = row[12];
	const uint32_t tag_terminal = row[13];
	const int      tag_big      = (row[14] & 2u) != 0;
	const int      tag_fixed    = (row[14] & TLV_FIXED_WIDTH) != 0;
	const int      has_end      = image->tlv_stride >= TLV_END_READS
	                              && (row[4] & TLV_HAS_END) != 0u;
	const uint64_t end_tag      = has_end
	        ? (uint64_t)u32_at(row + 20) | ((uint64_t)u32_at(row + 24) << 32)
	        : 0u;
	if (selector == SITU_WALK_NONE
	                || ((row[14] & TLV_UNORDERED) != 0u && tag_bytes > 1u)) {
		return SITU_WALK_UNSUPPORTED;
	}

	/* Back to the first row for this placement: `table_row` binary-searches
	 * and lands on any of them. The rows are consecutive, which is what
	 * lets a walk read them all without the record carrying a count. */
	while (rules > image->tlv_rules
	                && u32_at(rules - image->tlv_rule_stride) == index) {
		rules -= image->tlv_rule_stride;
	}

	uint32_t from = 0u;
	situ_walk_err err = situ_walk_offset_bits(image, message, len, shape,
	                                          index, &from);
	if (err != SITU_WALK_OK) {
		return err;
	}

	uint32_t at    = from / 8u;
	uint32_t count = 0u;

	/* The region's policies, for `validate` alone -- the count is every
	 * item the walk reads. Each item's identity against the tags `known`
	 * names, in the order the four backends ask: a tag outside them, a
	 * second of one admitted once, one below the last (26.738, 26.740,
	 * 26.741). A tag admitted once is a bit in `seen`, by its row's place
	 * among the region's rows, so more than 64 of them is declined rather
	 * than counted in memory this walker does not have. */
	const uint32_t policy        = policed ? (row[4] & 15u) : 0u;
	uint32_t       identity_code = SITU_WALK_NONE;
	const uint8_t *known         = NULL;
	uint32_t       known_n       = 0u;
	uint64_t       seen          = 0u;
	uint64_t       last          = 0u;
	int64_t        carried       = 0;
	if (policy != 0u) {
		if (image->tlv_stride < TLV_IDENTITY_READS) {
			return SITU_WALK_UNSUPPORTED;
		}
		identity_code = u32_at(row + 16);
		if (identity_code == SITU_WALK_NONE) {
			return SITU_WALK_UNSUPPORTED;
		}
		known = table_row(image->tlv_known, image->tlv_known_count,
		                  image->tlv_known_stride, index);
		if (known != NULL) {
			const uint8_t *end = image->tlv_known
			        + (size_t)image->tlv_known_count
			          * image->tlv_known_stride;
			while (known > image->tlv_known
			                && u32_at(known - image->tlv_known_stride)
			                   == index) {
				known -= image->tlv_known_stride;
			}
			for (const uint8_t *one = known;
			     one < end && u32_at(one) == index;
			     one += image->tlv_known_stride) {
				known_n += 1u;
			}
		}
		/* A policy naming tags has at least one row; none is an image
		 * without the section. A typed one needs rows wide enough to say
		 * how, none of them a type the image could not carry (255). */
		if (((policy & 14u) != 0u && known_n == 0u)
		                || ((policy & 4u) != 0u && known_n > 64u)
		                || ((policy & 8u) != 0u
		                    && image->tlv_known_stride < 20u)) {
			return SITU_WALK_UNSUPPORTED;
		}
		for (uint32_t k = 0u; (policy & 8u) != 0u && k < known_n; k++) {
			const uint8_t *one = known + (size_t)k * image->tlv_known_stride;
			if (one[13] == 255u && u32_at(one + 16) == SITU_WALK_NONE) {
				return SITU_WALK_UNSUPPORTED;
			}
		}
	}

	*stop = SITU_WALK_OK;
	while (at < len) {
		uint32_t used = 0u;
		uint64_t tag  = 0u;
		if (decode_number(message, len, at, tag_bytes, tag_terminal,
		                  tag_big, tag_fixed, &used, &tag) != SITU_WALK_OK
		                || used == 0u) {
			*stop = SITU_WALK_BOUNDS;
			break;
		}
		if (!number_spelled(tag_bytes, tag_terminal, row[14], used, tag)) {
			*stop = SITU_WALK_CONSTRAINT;
			break;
		}
		/* The tag `end` names closes the region: not an item, and where
		 * the walk stops having read everything (26.1261). */
		if (has_end && tag == end_tag) {
			if (ended != NULL) {
				*ended = at + used;
			}
			break;
		}

		walk_ctx ctx   = {image, message, len, shape, 0u};
		/* The parts, where the region reads any on from after the tag
		 * (26.1262): each decoded by its own program, then each extension
		 * applied in declaration order -- at most once a part, its cases
		 * compared with the value the tag gave -- its bytes the item's
		 * header. Every program below then reads the parts' slots. */
		int64_t  parts[TLV_PARTS_MAX + 1u];
		uint32_t part_count = 0u;
		{
			const uint8_t *prow = table_row(image->tlv_parts,
			                                image->tlv_part_count,
			                                image->tlv_part_stride, index);
			if (prow != NULL) {
				const uint8_t *pend = image->tlv_parts
				        + (size_t)image->tlv_part_count
				          * image->tlv_part_stride;
				while (prow > image->tlv_parts
				                && u32_at(prow - image->tlv_part_stride)
				                   == index) {
					prow -= image->tlv_part_stride;
				}
				for (; prow < pend && u32_at(prow) == index;
				     prow += image->tlv_part_stride) {
					const uint32_t slot = u32_at(prow + 4);
					int64_t        value = 0;
					if (slot >= TLV_PARTS_MAX) {
						return SITU_WALK_UNSUPPORTED;
					}
					err = eval_tagged(image, u32_at(prow + 8), ctx_load,
					                  &ctx, (int64_t)(len - at - used), 1,
					                  tag, &value);
					if (err != SITU_WALK_OK) {
						return err;
					}
					parts[slot] = value;
					if (slot + 1u > part_count) {
						part_count = slot + 1u;
					}
				}
			}
			const uint8_t *erow = part_count == 0u ? NULL
			        : table_row(image->tlv_extends, image->tlv_extend_count,
			                    image->tlv_extend_stride, index);
			if (erow != NULL) {
				const uint8_t *eend = image->tlv_extends
				        + (size_t)image->tlv_extend_count
				          * image->tlv_extend_stride;
				uint32_t extended = 0u;	/* a bit per slot already read */
				while (erow > image->tlv_extends
				                && u32_at(erow - image->tlv_extend_stride)
				                   == index) {
					erow -= image->tlv_extend_stride;
				}
				for (; erow < eend && u32_at(erow) == index;
				     erow += image->tlv_extend_stride) {
					const uint32_t slot  = u32_at(erow + 4);
					const uint64_t label = (uint64_t)u32_at(erow + 8)
					        | ((uint64_t)u32_at(erow + 12) << 32);
					const uint32_t wide  = u32_at(erow + 16);
					const uint32_t bias  = u32_at(erow + 20);
					uint64_t       value = 0u;
					if (slot >= part_count || wide > 8u) {
						return SITU_WALK_UNSUPPORTED;
					}
					if ((extended & (1u << slot)) != 0u
					                || (uint64_t)parts[slot] != label) {
						continue;
					}
					if (wide > len - at - used) {
						*stop = SITU_WALK_BOUNDS;
						break;
					}
					for (uint32_t i = 0u; i < wide; i++) {
						const uint32_t byte_at = tag_big ? i : wide - 1u - i;
						value = (value << 8)
						        | message[at + used + byte_at];
					}
					/* The 32 bits an item has for a part (26.1955). */
					parts[slot] = value > UINT32_MAX - (uint64_t)bias
					        ? (int64_t)UINT32_MAX : (int64_t)(value + bias);
					used += wide;
					extended |= 1u << slot;
				}
				if (*stop != SITU_WALK_OK) {
					break;
				}
			}
		}
		at += used;

		int64_t  which = 0;
		err = part_count != 0u
		        ? eval_parted(image, selector, ctx_load, &ctx,
		                      (int64_t)(len - at), tag, parts, part_count,
		                      &which)
		        : eval_tagged(image, selector, ctx_load, &ctx,
		                      (int64_t)(len - at), 1, tag, &which);
		if (err != SITU_WALK_OK) {
			return err;
		}

		/* The rule this selector names, or the `default` one. Walked in
		 * declaration order, which is the order a selector is matched in. */
		const uint8_t *found = NULL;
		const uint8_t *fallback = NULL;
		for (const uint8_t *one = rules;
		     one < image->tlv_rules
		           + (size_t)image->tlv_rule_count * image->tlv_rule_stride
		     && u32_at(one) == index;
		     one += image->tlv_rule_stride) {
			if (one[13] != 0u) {
				fallback = one;
			} else if (i64_at(one + 4) == which) {
				found = one;
				break;
			}
		}
		if (found == NULL) {
			found = fallback;
		}
		if (found == NULL) {
			*stop = SITU_WALK_CONSTRAINT;
			break;
		}

		const uint32_t rule_kind = found[12];
		const uint32_t fixed     = u32_at(found + 16);
		const uint32_t len_bytes    = found[20];
		const uint32_t len_terminal = found[21];
		const int      len_big      = (found[22] & 2u) != 0;
		const int      len_fixed    = (found[22] & TLV_FIXED_WIDTH) != 0;
		uint32_t       size = 0u;

		if (rule_kind == TLV_FIXED) {
			size = fixed == SITU_WALK_NONE ? 0u : fixed;
		} else if (rule_kind == TLV_SELF_DELIMITING) {
			/* The value IS a varint, read with the TAG varint's parameters
			 * -- which is what the generated C does. */
			uint64_t held = 0u;
			if (decode_number(message, len, at, tag_bytes, tag_terminal,
			                  tag_big, tag_fixed, &size, &held)
			                != SITU_WALK_OK
			                || size == 0u) {
				*stop = SITU_WALK_BOUNDS;
				break;
			}
			if (!number_spelled(tag_bytes, tag_terminal, row[14], size,
			                    held)) {
				*stop = SITU_WALK_CONSTRAINT;
				break;
			}
		} else if (rule_kind == TLV_COMPUTED) {
			/* The row carries the program's offset, and a row written
			 * before it did carries nothing: read by stride, as the
			 * loader does, and stop rather than guess where the value
			 * ends. */
			int64_t computed = 0;
			if (image->tlv_rule_stride < TLV_RULE_COMPUTED_READS) {
				*stop = SITU_WALK_CONSTRAINT;
				break;
			}
			const uint32_t size_code = u32_at(found + 24);
			if (size_code == SITU_WALK_NONE) {
				*stop = SITU_WALK_CONSTRAINT;
				break;
			}
			err = part_count != 0u
			        ? eval_parted(image, size_code, ctx_load, &ctx,
			                      (int64_t)(len - at), tag, parts,
			                      part_count, &computed)
			        : eval_tagged(image, size_code, ctx_load, &ctx,
			                      (int64_t)(len - at), 1, tag, &computed);
			if (err != SITU_WALK_OK) {
				return err;
			}
			/* Clamped at both ends, as the four backends clamp it
			 * (14.2b): a negative size is not a short item, and the
			 * bound below takes the rest. */
			if (computed < 0) {
				computed = 0;
			}
			if (computed > (int64_t)0xFFFFFFFF) {
				computed = (int64_t)0xFFFFFFFF;
			}
			size = (uint32_t)computed;
		} else if (rule_kind == TLV_PREFIXED) {
			uint64_t length = 0u;
			if ((found[22] & TLV_UNORDERED) != 0u && len_bytes > 1u) {
				return SITU_WALK_UNSUPPORTED;
			}
			if (decode_number(message, len, at, len_bytes, len_terminal,
			                  len_big, len_fixed, &used, &length)
			                != SITU_WALK_OK
			                || used == 0u) {
				*stop = SITU_WALK_BOUNDS;
				break;
			}
			at += used;
			if (length > (uint64_t)(len - at)) {
				*stop = SITU_WALK_BOUNDS;
				break;
			}
			if (!number_spelled(len_bytes, len_terminal, found[22], used,
			                    length)) {
				*stop = SITU_WALK_CONSTRAINT;
				break;
			}
			size = (uint32_t)length;
		} else {
			/* `default: error`, and a kind this build does not know. Both
			 * mean the same thing here -- where the value ends is not
			 * knowable, so the count stops. */
			*stop = SITU_WALK_CONSTRAINT;
			break;
		}

		if (size > len - at) {
			*stop = SITU_WALK_BOUNDS;
			break;
		}
		if (policy != 0u) {
			int64_t identity = 0;
			/* One slot past the parts: the identity of the item before,
			 * which a carried one is counted from (26.1955). */
			parts[part_count] = carried;
			err = eval_parted(image, identity_code, ctx_load, &ctx,
			                  (int64_t)(len - at), tag, parts,
			                  part_count + 1u, &identity);
			if (err != SITU_WALK_OK) {
				return err;
			}
			carried = identity;
			const uint64_t key    = (uint64_t)identity;
			uint32_t       flags  = 0u;
			uint32_t       slot   = 0u;
			int            listed = 0;
			const uint8_t *match  = NULL;
			for (uint32_t k = 0u; k < known_n; k++) {
				const uint8_t *one = known
				        + (size_t)k * image->tlv_known_stride;
				if ((uint64_t)i64_at(one + 4) == key) {
					flags  = one[12];
					slot   = k;
					listed = 1;
					match  = one;
					break;
				}
			}
			if ((policy & 2u) != 0u && (!listed || (flags & 1u) == 0u)) {
				*stop = SITU_WALK_CONSTRAINT;
				break;
			}
			if ((policy & 4u) != 0u && listed && (flags & 2u) != 0u) {
				if (((seen >> slot) & 1u) != 0u) {
					*stop = SITU_WALK_CONSTRAINT;
					break;
				}
				seen |= (uint64_t)1u << slot;
			}
			if ((policy & 1u) != 0u) {
				if (key < last) {
					*stop = SITU_WALK_CONSTRAINT;
					break;
				}
				last = key;
			}
			/* A value held to its type (26.1167), as the backends hold
			 * it: at most `width` bytes for one number, a whole number of
			 * elements otherwise, each element a struct's own checks. */
			if ((policy & 8u) != 0u && match != NULL && match[13] != 0u) {
				const uint32_t form  = match[13];
				const uint32_t width = u16_at(match + 14);
				if (form == 2u) {
					if (size > width) {
						*stop = SITU_WALK_CONSTRAINT;
						break;
					}
				} else if (form == 255u) {
					/* One struct over the whole value, on the wire it
					 * names (26.1956): a message in a message. */
					situ_walk_err  inner = SITU_WALK_OK;
					const uint32_t wire  = width & 0xFFu;
					const uint32_t most  = width >> 8;
					if (wire == 0xFFu || (int64_t)wire == which) {
						/* One that can hold this struct again is followed
						 * as deep as the schema says (26.1957). */
						situ_walk_image nested = *image;
						const uint32_t  level  = image->level_of == shape
						                         ? image->level : 0u;
						nested.level    = most != 0u ? level + 1u : 0u;
						nested.level_of = u32_at(match + 16);
						if (most != 0u && level >= most) {
							if ((match[12] & 4u) == 0u) {
								return SITU_WALK_UNSUPPORTED;
							}
							*stop = SITU_WALK_CONSTRAINT;
							break;
						}
						err = validate_deep(&nested, message + at, size,
						                    u32_at(match + 16), depth + 1u,
						                    &inner, NULL);
						if (err != SITU_WALK_OK) {
							return err;
						}
					}
					if (inner != SITU_WALK_OK) {
						*stop = inner;
						break;
					}
				} else if (width == 0u) {
					return SITU_WALK_UNSUPPORTED;
				} else if (size % width != 0u) {
					*stop = SITU_WALK_CONSTRAINT;
					break;
				} else if (form == 3u) {
					situ_walk_err inner = SITU_WALK_OK;
					for (uint32_t k = 0u; k < size && inner == SITU_WALK_OK;
					     k += width) {
						err = validate_deep(image, message + at + k, width,
						                    u32_at(match + 16), depth + 1u,
						                    &inner, NULL);
						if (err != SITU_WALK_OK) {
							return err;
						}
					}
					if (inner != SITU_WALK_OK) {
						*stop = inner;
						break;
					}
				}
			}
		}
		at    += size;
		count += 1u;
	}

	*out = count;
	return SITU_WALK_OK;
}

/* How many items a `tlv` region holds: the walk's count. */
situ_walk_err situ_walk_tlv_count(const situ_walk_image *image,
                                  const uint8_t *message, uint32_t len,
                                  uint32_t shape, uint32_t index,
                                  uint32_t *out)
{
	situ_walk_err stop = SITU_WALK_OK;

	return tlv_walk(image, message, len, shape, index, 0, 0u, out, &stop,
	                NULL);
}


/* How many entries an `indexed` region's offset table holds (9.3).
 *
 * The count is a program the image carries -- a literal or a field -- so
 * this is an evaluation rather than a walk, which is the whole difference
 * from the two above. */
situ_walk_err situ_walk_index_count(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t *out)
{
	const uint8_t *row = table_row(image->indexes, image->index_count,
	                               image->index_stride, index);
	if (row == NULL) {
		return SITU_WALK_UNSUPPORTED;
	}
	const uint32_t count_code = u32_at(row + 8);
	if (count_code == SITU_WALK_NONE) {
		return SITU_WALK_UNSUPPORTED;
	}

	uint32_t at = 0u;
	situ_walk_err err = situ_walk_offset_bits(image, message, len, shape,
	                                          index, &at);
	if (err != SITU_WALK_OK) {
		return err;
	}
	at /= 8u;

	walk_ctx ctx   = {image, message, len, shape, 0u};
	int64_t  count = 0;
	err = situ_walk_eval(image, count_code, length_load, &ctx,
	                     (int64_t)(at < len ? len - at : 0u), &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (count < 0 || count > 0xffffffff) {
		return SITU_WALK_BOUNDS;
	}
	*out = (uint32_t)count;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_count(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t index,
                              uint32_t *out)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* A text number's bracket is digits, not elements: `decimal u32 n[4]` is
	 * one number and asking it for four would be the array reading of the
	 * bracket that `traverse.classify` exists to stop. */
	if (held.radix != 0u) {
		return SITU_WALK_UNSUPPORTED;
	}
	/* A `while` run's count is whichever element first fails the predicate.
	 *
	 * This refused, saying that was "a walk this build does not have", and
	 * `while_walk` is four hundred lines above it and returns exactly that
	 * count -- it has been used by `size_bits_deep` since a run of records
	 * needed measuring. The sentence was true when it was written and
	 * nothing ever brought it back together with the function that
	 * falsified it, so it read as a design limit rather than a stale note
	 * (26.345).
	 *
	 * Depth zero, because a caller asking a run for its count is entering
	 * the walk rather than continuing one. */
	if (held.repeat_code != SITU_WALK_NONE) {
		uint32_t bytes = 0u;
		int      ended = 0;
		return while_walk(image, message, len, shape, index, 0u, out,
		                  &bytes, &ended);
	}

	if (held.array_count != SITU_WALK_NONE) {
		*out = held.array_count;
		return SITU_WALK_OK;
	}
	/* A delimited run of bytes counts its content, the terminator not
	 * among it (26.1171), as each backend's `_len` does. */
	if (held.type_struct == SITU_WALK_NONE
	    && delimiter_rules(image, index) != NULL) {
		uint32_t from       = 0u;
		uint32_t took       = 0u;
		int      terminated = 0;

		err = situ_walk_offset_bits(image, message, len, shape, index,
		                            &from);
		if (err != SITU_WALK_OK) {
			return err;
		}
		return arm_scan(image, message, len, shape, index, 0u, from / 8u,
		                out, &terminated, &took);
	}
	if (held.size_code == SITU_WALK_NONE) {
		return SITU_WALK_UNSUPPORTED;	/* not a run */
	}
	/* `uvar v[remaining]`: the program states BYTES, and the count is the
	 * whole varints from the run's start to the frame's end (26.742). */
	if (varint_rules(image, index) != NULL
	    && size_code_is_bytes(image, held.size_code)) {
		uint32_t from  = 0u;
		uint32_t reach = 0u;

		err = situ_walk_offset_bits(image, message, len, shape, index,
		                            &from);
		if (err != SITU_WALK_OK) {
			return err;
		}
		return varint_run_bits(image, message, len, shape, index, 0u,
		                       from / 8u, &reach, NULL, out);
	}

	walk_ctx  ctx    = {image, message, len, shape, 0u};
	walk_from anchor = {image, message, len, shape, index, 0u};
	int64_t   count  = 0;
	err = eval_lazy(image, held.size_code, length_load, &ctx,
	                remaining_from_member, &anchor, 0, 0, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* A length that goes negative reads as zero (14.2b): the run holds no
	 * element, as its width here and every other reader's count say. This
	 * answered BOUNDS, so BLE's `value[length - 1]` with a `length` of 0 was
	 * refused where the four print `len=0` (26.1684). */
	if (count < 0) {
		count = 0;
	}
	/* The bare `x[remaining]` states bytes, and a count of values is how
	 * many of them those hold (26.1837). */
	if (held.type_struct == SITU_WALK_NONE
	    && held.element_bits != SITU_WALK_NONE && held.element_bits != 0u
	    && size_code_is_bytes(image, held.size_code)) {
		count = count * 8 / (int64_t)held.element_bits;
	}

	const uint32_t most = count_most(image, held.size_code);

	*out = count > (int64_t)most ? most : (uint32_t)count;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_element(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index,
                               uint32_t at, uint64_t *out)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* A RUN OF VARINTS, which has no element width to multiply by. Before
	 * the refusal below, which is what it got (26.683). The bare
	 * `[remaining]` form is one of these, its count a walk to the frame's
	 * end (26.742). */
	if (varint_rules(image, index) != NULL
	    && (held.array_count != SITU_WALK_NONE
	        || held.size_code != SITU_WALK_NONE)) {
		return varint_run_element(image, message, len, shape, index, at,
		                          out);
	}
	if (held.element_bits == SITU_WALK_NONE || held.element_bits == 0u) {
		return SITU_WALK_UNSUPPORTED;
	}

	uint32_t count = 0u;
	err = situ_walk_count(image, message, len, shape, index, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (at >= count) {
		return SITU_WALK_BOUNDS;
	}

	uint32_t start = 0u;
	err = situ_walk_offset_bits(image, message, len, shape, index, &start);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (held.element_bits != 0u && at > 0xffffffffu / held.element_bits) {
		return SITU_WALK_BOUNDS;
	}
	const uint32_t into = at * held.element_bits;
	if (into > 0xffffffffu - start) {
		return SITU_WALK_BOUNDS;
	}

	return read_at(message, len, &held, start + into, held.element_bits, out);
}

/* -- validate ------------------------------------------------------------ */

/* `image_check`: what one constraint row asks. The numbering is the packer's
 * and the order rows appear in is the order they are asked, the first
 * failure being the answer. */
#define CHECK_MUST_EQ        0u
#define CHECK_MINIMUM        1u
#define CHECK_MAXIMUM        2u
#define CHECK_MUST_BE_ZERO   3u
#define CHECK_MUST_BE_ONE    4u
#define CHECK_ENUM_KNOWN     5u
#define CHECK_FITS_FRAME     6u
#define CHECK_DIGITS_VALID   9u
#define CHECK_DIGITS_MINIMAL 10u

#define CHECK_TERMINATED     7u
#define CHECK_NUL_TERMINATED 11u
#define CHECK_ENCODED_AS     12u
#define CHECK_ZERO_RUN       13u
#define CHECK_PINNED_RUN     14u
#define CHECK_ARM_SELECTED   8u
#define CHECK_ENCODED_FROM   15u
#define CHECK_ENCODING_ARM   16u
#define CHECK_PAD_LENGTH_MIN 17u
#define CHECK_PAD_LENGTH_MAX 18u
/* A bound written over a field: the row's value is where its program starts,
 * and the kind less BY is the comparison (26.902). */
#define CHECK_MUST_EQ_BY     19u
#define CHECK_MINIMUM_BY     20u
#define CHECK_MAXIMUM_BY     21u

/* A member's value against a bound the image or an expression states, the
 * value read as its own signedness says: -1 below, 0 equal, 1 above. An
 * UNSIGNED value past INT64_MAX is that large; cast to `int64_t` it read
 * below zero, so `u64 x [max = 1000]` holding 2^64 - 1 passed and `[min =
 * 5]` refused it, the reverse of `walk.py` (26.1148). */
static int compare_value(uint64_t value, int is_signed, int64_t bound)
{
	if (is_signed) {
		const int64_t held = (int64_t)value;

		return held < bound ? -1 : held > bound ? 1 : 0;
	}
	if (bound < 0) {
		return 1;
	}
	return value < (uint64_t)bound ? -1 : value > (uint64_t)bound ? 1 : 0;
}
#define CHECK_BY             19u
/* `[ascending]` (26.985): not an `image_check` row, its own table carries
 * it; numbered after the three above so the two walkers keep one list. */
#define CHECK_ASCENDING      22u
/* Every element of an enum run is one of its members (26.1013). */
#define CHECK_ENUM_EACH      23u
/* `[chars]` (26.1099): four rows, each holding 64 bits of the class's
 * 256-bit table, low bit first -- byte b is bit b % 64 of the row whose kind
 * is CHECK_CHARS + b / 64. */
#define CHECK_CHARS          24u
#define CHECK_CHARS_LAST     27u
/* `[matches]` (26.1473): the value is the grammar's offset in its section. */
#define CHECK_MATCHES        28u
/* No row: the identity a refused `follow` is named by, on its run
 * (26.1486). */
#define CHECK_FOLLOW         29u
/* `[remaining] max N` counted (26.1802): the value is N. */
#define CHECK_ELEMENTS_MAX   30u
/* The value's bits are a float's (26.1843): the bounds after it compare
 * that. */
#define CHECK_IS_FLOAT       31u

/* Whether a float breaks a bound of `kind`. Asked by itself and not as an
 * order, a NaN having none: it is above no maximum and below no minimum, and
 * is not equal, as in every backend. */
static int float_breaks(uint64_t bits, uint32_t width, uint8_t kind,
                        int64_t bound)
{
	const double against = (double)bound;
	double       held;

	/* Unions, this file asking for no library. */
	if (width == 64u) {
		union { uint64_t bits; double value; } whole;

		whole.bits = bits;
		held = whole.value;
	} else {
		union { uint32_t bits; float value; } half;

		half.bits = (uint32_t)bits;
		held = (double)half.value;
	}
	if (kind == CHECK_MINIMUM) {
		return held < against;
	}
	if (kind == CHECK_MAXIMUM) {
		return held > against;
	}
	return !(held >= against && held <= against);
}

/* Whether the rows of a member say its value is a float. */
static int value_is_float(const situ_walk_image *image, const uint8_t *checks,
                          uint32_t rows)
{
	for (uint32_t c = 0u; c < rows; c++) {
		if (checks[c * image->constraint_stride + 12] == CHECK_IS_FLOAT) {
			return 1;
		}
	}
	return 0;
}

/* Whether `data` is a word of the grammar recorded at `at` in the image's
 * grammar section: 1 or 0, or -1 where the record runs past its section
 * or names a state it lacks. The DFA one table step a byte, as every
 * backend runs it, stopping at the dead state. `report.grammar_accepts`. */
static int grammar_accepts(const situ_walk_image *image, int64_t at,
                           const uint8_t *data, uint32_t len)
{
	const uint8_t *blob = image->grammars;
	uint32_t       states, classes, state = 0u;
	int32_t        dead;
	uint64_t       bits_at, table_at;

	if (blob == NULL || at < 0
	    || (uint64_t)at + 264u > (uint64_t)image->grammars_len) {
		return -1;
	}
	blob   += (uint32_t)at;
	states  = (uint32_t)blob[0] | (uint32_t)blob[1] << 8;
	classes = (uint32_t)blob[2] | (uint32_t)blob[3] << 8;
	dead    = (int32_t)u32_at(blob + 4);
	bits_at = 264u;
	table_at = bits_at + (states + 7u) / 8u + ((states + 7u) / 8u) % 2u;
	if (states == 0u || classes == 0u
	    || (uint64_t)at + table_at + 2u * (uint64_t)states * classes
	       > (uint64_t)image->grammars_len) {
		return -1;
	}
	for (uint32_t i = 0u; i < len; i++) {
		const uint8_t *cell = blob + table_at
		                      + 2u * ((uint64_t)state * classes
		                              + blob[8u + data[i]]);

		state = (uint32_t)cell[0] | (uint32_t)cell[1] << 8;
		if (state >= states) {
			return -1;
		}
		if ((int32_t)state == dead) {
			return 0;
		}
	}
	return (blob[bits_at + (state >> 3)] >> (state & 7u)) & 1u;
}

/* `text_flags` bit 2: the member compares case-insensitively (0055). */
#define TEXT_CASE_INSENSITIVE 4u

/* `[encoding = ...]`, as the packer numbers it (pack.ENCODING_CODE). */
#define ENCODING_ASCII    0
#define ENCODING_UTF8     1
#define ENCODING_UTF16LE  2
#define ENCODING_UTF16BE  3

/* Whether a span is well-formed UTF-8: no overlong form, no surrogate half,
 * nothing past U+10FFFF, no truncated sequence, no bad continuation byte.
 *
 * The second copy of this state machine in the repository, and deliberately
 * so. `runtime/c/situ.h` has the first, and generated code links that; the
 * walker links nothing, which is the whole of what makes it droppable into
 * an arena. The alternative was for a walker to depend on the runtime it
 * exists to be independent of. `edges.situ` carries the case that holds the
 * two to the same answer.
 */
static int utf8_valid(const uint8_t *data, uint32_t len)
{
	uint32_t i = 0u;

	while (i < len) {
		const uint8_t lead = data[i];
		uint32_t      extra;
		uint32_t      code;
		uint32_t      least;

		if (lead < 0x80u) {
			i++;
			continue;
		}

		if (lead >= 0xc2u && lead <= 0xdfu) {
			extra = 1u; code = lead & 0x1fu; least = 0x80u;
		} else if (lead >= 0xe0u && lead <= 0xefu) {
			extra = 2u; code = lead & 0x0fu; least = 0x800u;
		} else if (lead >= 0xf0u && lead <= 0xf4u) {
			extra = 3u; code = lead & 0x07u; least = 0x10000u;
		} else {
			return 0;	/* a continuation, an overlong lead, or 0xf5 up */
		}

		if (i + extra >= len) {
			return 0;	/* truncated: the sequence runs off the end */
		}
		for (uint32_t k = 1u; k <= extra; k++) {
			if ((data[i + k] & 0xc0u) != 0x80u) {
				return 0;
			}
			code = (code << 6) | (uint32_t)(data[i + k] & 0x3fu);
		}

		if (code < least) {
			return 0;	/* overlong: a second spelling of a shorter form */
		}
		if (code >= 0xd800u && code <= 0xdfffu) {
			return 0;	/* a surrogate half, which UTF-8 may not carry */
		}
		if (code > 0x10ffffu) {
			return 0;
		}

		i += extra + 1u;
	}
	return 1;
}

/* UTF-16, the walker's own copy for the same reason as utf8_valid above: it
 * links nothing. `big` picks the byte order, which is the encoding's and not
 * the field's (0044). A lone surrogate -- a high or low half with no partner
 * -- decodes to no character and is rejected the way an overlong utf8 form is.
 */
static int utf16_valid(const uint8_t *data, uint32_t len, int big)
{
	uint32_t i = 0u;

	if ((len & 1u) != 0u) {
		return 0;	/* an odd byte count is not whole code units */
	}
	while (i < len) {
		const uint32_t hi   = big ? data[i] : data[i + 1u];
		const uint32_t lo   = big ? data[i + 1u] : data[i];
		const uint32_t unit = (hi << 8) | lo;

		if (unit >= 0xd800u && unit <= 0xdbffu) {
			uint32_t low;

			if (i + 4u > len) {
				return 0;	/* no room for the low half */
			}
			low = big ? (uint32_t)((data[i + 2u] << 8) | data[i + 3u])
			          : (uint32_t)((data[i + 3u] << 8) | data[i + 2u]);
			if (low < 0xdc00u || low > 0xdfffu) {
				return 0;	/* a high surrogate not followed by a low one */
			}
			i += 4u;
			continue;
		}
		if (unit >= 0xdc00u && unit <= 0xdfffu) {
			return 0;	/* a low surrogate with no high one before it */
		}
		i += 2u;
	}
	return 1;
}

/* The first constraint row for a member, or NULL. Contiguous, like the arms
 * table and for the same reason. */
static const uint8_t *check_rows(const situ_walk_image *image, uint32_t index,
                                 uint32_t *count)
{
	const uint8_t *found = table_row(image->constraints,
	                                 image->constraint_count,
	                                 image->constraint_stride, index);
	if (found == NULL) {
		*count = 0u;
		return NULL;
	}

	while (found > image->constraints
	                && u32_at(found - image->constraint_stride) == index) {
		found -= image->constraint_stride;
	}

	const uint8_t *last = image->constraints
	                    + image->constraint_count * image->constraint_stride;
	uint32_t       n    = 0u;
	while (found + n * image->constraint_stride < last
	                && u32_at(found + n * image->constraint_stride) == index) {
		n += 1u;
	}

	*count = n;
	return found;
}

static int must_be_terminated_at(const situ_walk_image *image, uint32_t index)
{
	uint32_t       rows   = 0u;
	const uint8_t *checks = check_rows(image, index, &rows);

	for (uint32_t c = 0u; checks != NULL && c < rows; c++) {
		if (checks[c * image->constraint_stride + 12] == CHECK_TERMINATED) {
			return 1;
		}
	}
	return 0;
}

static int enum_admits(const situ_walk_image *image, uint32_t which,
                       int64_t value)
{
	for (uint32_t i = 0u; i < image->enum_value_count; i++) {
		const uint8_t *row = image->enum_values + i * image->enum_value_stride;
		if (u32_at(row) == which && i64_at(row + 4) == value) {
			return 1;
		}
	}
	return 0;
}

/* Whether each of `count` elements at `from` is a member of the enum, read
 * in the run's own byte order (26.1013). */
static int enum_each(const situ_walk_image *image,
                     const situ_walk_placement *held, const uint8_t *from,
                     uint32_t count, uint32_t which)
{
	const uint32_t step = held->element_bits / 8u;

	for (uint32_t element = 0u; element < count; element++) {
		const uint8_t *one   = from + element * step;
		uint64_t       value = 0u;

		for (uint32_t k = 0u; k < step; k++) {
			value = (value << 8) | one[held->endian == ENDIAN_LITTLE
			                           ? step - 1u - k : k];
		}
		if ((held->flags & FLAG_SIGNED) != 0u && step < 8u) {
			const uint64_t sign = (uint64_t)1u << (step * 8u - 1u);

			value = (value ^ sign) - sign;
		}
		if (!enum_admits(image, which, (int64_t)value)) {
			return 0;
		}
	}
	return 1;
}

/* The encoding another member of this message names (0058).

 * `[encoding = from(f)]` puts two rows in the image and this reads both.
 * CHECK_ENCODED_FROM, on the governed member, says WHERE the answer is --
 * `source` is that placement. CHECK_ENCODING_ARM, on the source, says what
 * each arm MEANS, one row per arm of the token set in declaration order.
 * Two tables meet here and neither was written for this: the pinned runs are
 * the set's arms, written for its own membership check, and the arm is found
 * by position in that table and read by position in this one. So the mapping
 * needs no third table and no name.
 *
 * `*found` stays 0 where the source's bytes match no arm. That is
 * unreachable through a well-formed message -- the source is earlier in
 * placement order and carries the membership check, so an unmatched source
 * has already been refused -- and it is a silence rather than a verdict for
 * the same reason C's generated `default:` arm is.
 *
 * A set the packer could not write both halves for disowns the struct rather
 * than arriving here short, so a count that does not match is this walk
 * misreading the image rather than the message being wrong. */
/* Whether a span is in the encoding `how` names. -1 for a code this build
 * does not know, which makes the struct unanswerable rather than clean. */
static int encoded_ok(const uint8_t *data, uint32_t len, int64_t how)
{
	if (how == ENCODING_ASCII) {
		for (uint32_t d = 0u; d < len; d++) {
			if (data[d] > 0x7fu) {
				return 0;
			}
		}
		return 1;
	}
	if (how == ENCODING_UTF8) {
		return utf8_valid(data, len);
	}
	if (how == ENCODING_UTF16LE) {
		return utf16_valid(data, len, 0);
	}
	if (how == ENCODING_UTF16BE) {
		return utf16_valid(data, len, 1);
	}
	return -1;
}


static situ_walk_err declared_encoding(const situ_walk_image *image,
                                       const uint8_t *message, uint32_t len,
                                       uint32_t shape, uint32_t source,
                                       int *found, int *cut, int64_t *how)
{
	situ_walk_placement held;
	situ_walk_err       err;
	uint32_t            at   = 0u;
	uint32_t            wide = 0u;
	uint32_t            content;
	uint32_t            rows = 0u;
	uint32_t            arms = 0u;
	uint32_t            named = 0u;
	uint32_t            position = 0u;
	int                 matched = -1;
	const uint8_t      *checks;
	const uint8_t      *said;
	const uint8_t      *one;

	*found = 0;
	*cut   = 0;

	err = situ_walk_placement_at(image, source, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}
	err = situ_walk_offset_bits(image, message, len, shape, source, &at);
	if (err == SITU_WALK_UNSUPPORTED) {
		return err;
	}
	if (err != SITU_WALK_OK) {
		*cut = 1;
		return SITU_WALK_OK;
	}
	err = situ_walk_size_bits(image, message, len, shape, source, &wide);
	if (err == SITU_WALK_UNSUPPORTED) {
		return err;
	}
	if (err != SITU_WALK_OK) {
		*cut = 1;
		return SITU_WALK_OK;
	}

	content = wide / 8u;
	if (delimiter_rules(image, source) != NULL) {
		int      terminated = 0;
		uint32_t took       = 0u;

		err = arm_scan(image, message, len, shape, source, 0u, at / 8u,
		               &content, &terminated, &took);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK) {
			*cut = 1;
			return SITU_WALK_OK;
		}
	}
	if (at / 8u > len || content > len - at / 8u) {
		*cut = 1;
		return SITU_WALK_OK;
	}
	said = message + at / 8u;

	for (one = first_pinned(image, source);
	     one != NULL
	     && one < image->pinned_runs
	              + (size_t)image->pinned_run_count * image->pinned_run_stride
	     && u32_at(one) == source;
	     one += image->pinned_run_stride) {
		if (matched < 0
		                && same_run(one + 5, one[4], said, content,
		                            (held.text_flags
		                             & TEXT_CASE_INSENSITIVE) != 0u)) {
			matched = (int)arms;
		}
		arms += 1u;
	}

	checks = check_rows(image, source, &rows);
	for (uint32_t c = 0u; c < rows; c++) {
		const uint8_t *row = checks + c * image->constraint_stride;

		if (row[12] != CHECK_ENCODING_ARM) {
			continue;
		}
		if (matched >= 0 && position == (uint32_t)matched) {
			*how   = i64_at(row + 4);
			*found = 1;
		}
		position += 1u;
		named    += 1u;
	}
	if (named != arms) {
		return SITU_WALK_MALFORMED;
	}
	return SITU_WALK_OK;
}


static situ_walk_err validate_deep(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t depth,
                                   situ_walk_err *verdict,
                                   situ_walk_why *why);

/* A `follow`'s chain, walked as the four backends walk it (26.1475):
 * each pointer strictly before itself, at most `hops` of them and `total`
 * bytes of elements behind them; behind a pointer the run has to be there
 * and end by its own `while`, and each element is held to its own checks.
 * The first view's run is the struct's own validation's already.
 * `report._follow`. `*verdict` is SITU_WALK_OK where the struct has none. */
static situ_walk_err follow_walk(const situ_walk_image *image,
                                 const uint8_t *message, uint32_t len,
                                 uint32_t shape, uint32_t depth,
                                 situ_walk_err *verdict)
{
	const uint8_t      *row = NULL;
	situ_walk_placement held;
	situ_walk_err       err;
	const uint8_t      *at_msg = message;
	uint32_t            at_len = len;
	uint32_t            jumps  = 0u;
	uint32_t            behind = 0u;

	*verdict = SITU_WALK_OK;
	for (uint32_t i = 0u; i < image->follow_count; i++) {
		const uint8_t *one = image->follows + (size_t)i * image->follow_stride;

		if (u32_at(one) == shape) {
			row = one;
		}
	}
	if (row == NULL) {
		return SITU_WALK_OK;
	}
	if (image->root == NULL || message < image->root) {
		return SITU_WALK_UNSUPPORTED;	/* no message to follow into */
	}
	const uint32_t run   = u32_at(row + 4);
	const uint32_t cond  = u32_at(row + 8);
	const uint32_t where = u32_at(row + 12);
	const uint32_t hops  = u32_at(row + 16);
	const uint32_t total = u32_at(row + 20);

	err = situ_walk_placement_at(image, run, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}
	const uint32_t element = held.type_struct;
	const uint32_t cap = held.repeat_cap != 0u ? held.repeat_cap : 0xffffu;

	for (;;) {
		uint32_t       start = 0u;
		uint32_t       pos;
		uint32_t       n     = 0u;
		const uint8_t *last  = NULL;
		uint32_t       last_extent = 0u;
		int64_t        flag  = 0;

		err = offset_bits_deep(image, at_msg, at_len, shape, run, depth,
		                       &start);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || start % 8u) {
			*verdict = jumps ? SITU_WALK_CONSTRAINT : SITU_WALK_OK;
			return SITU_WALK_OK;
		}
		for (pos = start / 8u; pos < at_len && n < cap; ) {
			uint32_t extent = 0u;

			err = struct_extent(image, at_msg + pos, at_len - pos, element,
			                    depth + 1u, &extent);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK || extent == 0u
			    || extent > at_len - pos) {
				break;
			}
			if (jumps) {
				situ_walk_err inner = SITU_WALK_OK;

				err = validate_deep(image, at_msg + pos, extent, element,
				                    depth + 1u, &inner, NULL);
				if (err != SITU_WALK_OK) {
					return err;
				}
				if (inner != SITU_WALK_OK) {
					*verdict = inner;
					return SITU_WALK_OK;
				}
			}
			{
				walk_ctx ctx = {image, at_msg + pos, extent, element,
				                depth + 1u};

				err = situ_walk_eval(image, cond, ctx_load, &ctx, 0, &flag);
				if (err != SITU_WALK_OK) {
					return err;
				}
			}
			if (!flag) {
				behind += extent;
				if (behind > total) {
					*verdict = SITU_WALK_CONSTRAINT;
					return SITU_WALK_OK;
				}
			}
			last        = at_msg + pos;
			last_extent = extent;
			pos += extent;
			n   += 1u;
			if (held.repeat_code != SITU_WALK_NONE) {
				walk_ctx ctx = {image, last, at_len - (uint32_t)(last - at_msg),
				                element, depth + 1u};

				err = situ_walk_eval(image, held.repeat_code, length_load, &ctx,
				                     (int64_t)(at_len - pos), &flag);
				if (err != SITU_WALK_OK || flag == 0) {
					break;
				}
			}
		}
		if (last == NULL) {
			*verdict = jumps ? SITU_WALK_CONSTRAINT : SITU_WALK_OK;
			return SITU_WALK_OK;
		}
		{
			walk_ctx ctx = {image, last, last_extent, element, depth + 1u};
			int64_t  to  = 0;

			if (jumps && held.repeat_code != SITU_WALK_NONE) {
				walk_ctx going = {image, last,
				                  at_len - (uint32_t)(last - at_msg),
				                  element, depth + 1u};

				err = situ_walk_eval(image, held.repeat_code, length_load,
				                     &going, 0, &flag);
				if (err != SITU_WALK_OK) {
					return err;
				}
				if (flag) {
					*verdict = SITU_WALK_CONSTRAINT;
					return SITU_WALK_OK;
				}
			}
			err = situ_walk_eval(image, cond, ctx_load, &ctx, 0, &flag);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (!flag) {
				return SITU_WALK_OK;
			}
			err = situ_walk_eval(image, where, ctx_load, &ctx, 0, &to);
			if (err != SITU_WALK_OK) {
				return err;
			}
			jumps += 1u;
			if (to < 0 || (uint64_t)to >= (uint64_t)(last - image->root)
			    || jumps > hops) {
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
			at_msg = image->root + (uint32_t)to;
			at_len = image->root_len - (uint32_t)to;
		}
	}
}

/* `why` may be NULL, and one sink rather than a guard at every refusal: that
 * is the shape the generated `check` already uses for its `which`, and it is
 * what keeps each of the twenty refusals below one `record` call.
 *
 * Twenty rather than the fifteen in `validate_deep`: the arm helpers refuse
 * too, and a first sweep that checked only `validate_deep` reported every
 * site covered. The population is every refusal the walk can make, not every
 * refusal in the function being edited. */
static void record(situ_walk_why *why, uint32_t placement, uint8_t check)
{
	if (why != NULL) {
		why->placement = placement;
		why->check     = check;
	}
}

/* The selected SCALAR or byte-run arm's own constraints (26.417).
 *
 * `report._arm_constraints` is what this mirrors, down to which families are
 * asked and which are deliberately left alone.
 *
 * Reached only from `arm_validates`, and only for the arm the discriminant
 * actually chose. THAT GATE IS THE WHOLE OF WHY READING THE ARM'S BYTES HERE
 * IS SAFE: every arm of a variant sits at the SAME offset, so these readers
 * answer for an unselected arm exactly as readily as for a selected one --
 * and answer nonsense. Measured on `edges.signed_kind`, whose arms are a
 * two-byte `marker` and a one-byte `flag`: with `kind = 2` the marker's span
 * reads the flag and the trailer as `05 09`, and with `kind = 1` the flag
 * reads `marker`'s first byte as 66, which `[max = 7]` refuses. Neither is a
 * value the message states, so a build that has lost the gate REFUSES the
 * two ordinary cells -- frames all four code backends accept.
 *
 * WHAT THE PACKER WRITES FOR AN ARM AND WHAT THE FOUR BACKENDS EMIT, which
 * is currently a pinned span, a run's span checks, a delimited arm's
 * terminator, the value comparisons, and an enum's membership -- eight
 * check kinds. Any OTHER kind on an arm is passed over rather than refused:
 * the backends check no more than these, so silence agrees with them, where
 * UNSUPPORTED would decline every struct `report._arm_constraints` answers
 * for.
 *
 * THE LIST IS NOT A CONSTANT AND THIS SENTENCE HAS BEEN WRONG TWICE. It
 * said "three families" while the emitters had learned two more -- the run
 * span checks of 26.425 and the delimited terminator of 26.423 -- because
 * the Python docstring this mirrors was corrected and its mirror here was
 * not. So read it as a claim about what the emitters do, and count
 * `CHECK_` cases in the body rather than trusting the number in the prose.
 *
 * Membership was the LAST of the three and its absence ran the other way
 * round from the rest of 26.417. The four backends have always emitted
 * `_enum_check` for a scalar arm, so they refused values both walkers took
 * -- and nothing could observe it, because an enum-typed scalar arm did not
 * compile in C++ at all (26.411) and no schema could carry one. 26.420 made
 * the construct buildable and 26.421 taught the image to carry the row;
 * `edges.typed_kind` is the case.
 *
 * Measured through the ARM rather than through the variant member, which is
 * the other way round from `arm_validates` above and is what the Python walk
 * does. An arm placement carries the variant member's offset where the image
 * knows one and refuses where it does not, so both walkers answer BOUNDS for
 * an arm at a dynamic offset rather than one of them reading bytes the other
 * declines.
 */
static situ_walk_err arm_constraints(const situ_walk_image *image,
                                     const uint8_t *message, uint32_t len,
                                     uint32_t shape, uint32_t chosen,
                                     const situ_walk_placement *arm,
                                     situ_walk_err *verdict,
                                     situ_walk_why *why)
{
	uint32_t       rows   = 0u;
	const uint8_t *checks = check_rows(image, chosen, &rows);
	uint32_t       pinned = 0u;
	uint32_t       values = 0u;
	uint64_t       value  = 0u;
	situ_walk_err  err;

	if (checks == NULL) {
		return SITU_WALK_OK;
	}

	for (uint32_t c = 0u; c < rows; c++) {
		const uint8_t kind = checks[c * image->constraint_stride + 12];

		if (kind == CHECK_PINNED_RUN || kind == CHECK_NUL_TERMINATED
		                || kind == CHECK_ENCODED_AS
		                || kind == CHECK_ZERO_RUN
		                || kind == CHECK_TERMINATED
		                || kind == CHECK_CHARS
		                || kind == CHECK_MATCHES) {
			pinned += 1u;
		} else if (kind == CHECK_MUST_EQ || kind == CHECK_MINIMUM
		                || kind == CHECK_MAXIMUM
		                || kind == CHECK_MUST_BE_ZERO
		                || kind == CHECK_MUST_BE_ONE
		                || kind == CHECK_DIGITS_VALID
		                || kind == CHECK_DIGITS_MINIMAL
		                || kind == CHECK_ENUM_KNOWN
		                || (kind >= CHECK_MUST_EQ_BY
		                    && kind <= CHECK_MAXIMUM_BY)) {
			values += 1u;
		}
	}

	/* The span before the value, in the Python walk's order: the first
	 * failure is the answer, so which question is asked first decides which
	 * refusal is reported. */
	if (pinned > 0u) {
		uint32_t       at      = 0u;
		uint32_t       wide    = 0u;
		uint32_t       content;
		const uint8_t *data;
		/* A member with no delimiter cannot be unterminated, so the
		 * default is the answer for everything but the scan below. */
		int            terminated = 1;

		err = situ_walk_offset_bits(image, message, len, shape, chosen, &at);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK) {
			record(why, chosen, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		err = situ_walk_size_bits(image, message, len, shape, chosen, &wide);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK) {
			record(why, chosen, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}

		/* A delimited arm's span is its content PLUS its delimiter, because
		 * that is where the next member starts, and a delimiter is no part
		 * of what the schema called text. `report._span_bytes` makes the
		 * same cut for a member and the backends pass `_len` here. */
		content = wide / 8u;
		if (delimiter_rules(image, chosen) != NULL) {
			uint32_t took       = 0u;

			err = situ_walk_scan(image, message, len, chosen, at / 8u,
			                     &content, &terminated, &took);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				record(why, chosen, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}
		if (at / 8u > len || content > len - at / 8u) {
			record(why, chosen, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		data = message + at / 8u;

		/* THE DELIMITER IS THERE (26.423), and asked before the span
		 * checks below because that is the order `report._arm_constraints`
		 * asks it in and the order C emits: the terminator decides whether
		 * there is a content span to ask anything else about. A delimited
		 * arm had no row and no reader, so a frame whose arm ran to the end
		 * of the buffer was reported by the FOLLOWING member's bounds
		 * rather than by this one's missing delimiter -- `walker: 1  C: 2`
		 * on the first draw the corpus offered. */
		if (!terminated) {
			for (uint32_t c = 0u; c < rows; c++) {
				if (checks[c * image->constraint_stride + 12]
				                != CHECK_TERMINATED) {
					continue;
				}
				record(why, chosen, CHECK_TERMINATED);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}

		for (uint32_t c = 0u; c < rows; c++) {
			const uint8_t *row  = checks + c * image->constraint_stride;
			const int64_t  want = i64_at(row + 4);
			uint32_t       seen = 0u;
			int            bad  = 1;

			/* A terminator and a declared encoding, over the same span
			 * the pinned compare reads (26.425). The four backends check
			 * these behind the discriminant since 26.422 and the image
			 * carried no row, so the differential caught `spanned_arm` on
			 * the first draw: `walker: 0  C: 2` over a `label[4]` with no
			 * terminator in it. */
			if (row[12] == CHECK_NUL_TERMINATED) {
				int seen_nul = 0;
				for (uint32_t b = 0u; b < content; b++) {
					if (data[b] == 0u) {
						seen_nul = 1;
						break;
					}
				}
				if (!seen_nul) {
					record(why, chosen, CHECK_NUL_TERMINATED);
					*verdict = SITU_WALK_CONSTRAINT;
					return SITU_WALK_OK;
				}
				continue;
			}
			/* A PAD inside an arm: reserved, and a RUN, so every byte of
			 * the aligned span has to be zero. The member path says the
			 * same thing over the same span a few hundred lines below,
			 * and the value families further down cannot answer it -- a
			 * scalar read of a three-byte pad takes one byte, which is
			 * the accessor 26.853 declined for this reason. */
			if (row[12] == CHECK_ZERO_RUN) {
				/* The row's value is the byte each is, 0xff in a run of
				 * ones (26.1845). */
				const uint8_t each = row[4];

				for (uint32_t b = 0u; b < content; b++) {
					if (data[b] != each) {
						record(why, chosen, each != 0u ? CHECK_MUST_BE_ONE
						                               : CHECK_ZERO_RUN);
						*verdict = SITU_WALK_CONSTRAINT;
						return SITU_WALK_OK;
					}
				}
				continue;
			}
			/* An arm's `[chars]` (26.1105): the class whole from its four
			 * rows, as the member path builds it, over the arm's span. */
			if (row[12] == CHECK_CHARS) {
				uint64_t quarter[4] = { 0u, 0u, 0u, 0u };
				uint32_t found      = 0u;

				for (uint32_t q = 0u; q < rows; q++) {
					const uint8_t *other =
					        checks + q * image->constraint_stride;

					if (other[12] >= CHECK_CHARS
					                && other[12] <= CHECK_CHARS_LAST) {
						quarter[other[12] - CHECK_CHARS]
						        = (uint64_t)i64_at(other + 4);
						found += 1u;
					}
				}
				if (found != 4u) {
					return SITU_WALK_MALFORMED;
				}
				for (uint32_t b = 0u; b < content; b++) {
					if (((quarter[data[b] >> 6] >> (data[b] & 63u)) & 1u)
					                == 0u) {
						record(why, chosen, CHECK_CHARS);
						*verdict = SITU_WALK_CONSTRAINT;
						return SITU_WALK_OK;
					}
				}
				continue;
			}
			/* And its `[matches]` (26.1473). */
			if (row[12] == CHECK_MATCHES) {
				const int ok = grammar_accepts(image, i64_at(row + 4), data,
				                               content);

				if (ok < 0) {
					return SITU_WALK_MALFORMED;
				}
				if (!ok) {
					record(why, chosen, CHECK_MATCHES);
					*verdict = SITU_WALK_CONSTRAINT;
					return SITU_WALK_OK;
				}
				continue;
			}
			if (row[12] == CHECK_ENCODED_AS) {
				const int ok = encoded_ok(data, content, want);

				if (ok < 0) {
					return SITU_WALK_UNSUPPORTED;
				}
				if (!ok) {
					record(why, chosen, CHECK_ENCODED_AS);
					*verdict = SITU_WALK_CONSTRAINT;
					return SITU_WALK_OK;
				}
				continue;
			}
			if (row[12] != CHECK_PINNED_RUN) {
				continue;
			}
			/* Case folding belongs to the SET rather than to the member
			 * (0055), so an arm of that set folds for the same reason a
			 * member does. */
			for (const uint8_t *one = first_pinned(image, chosen);
			     one != NULL
			     && one < image->pinned_runs
			              + (size_t)image->pinned_run_count
			                * image->pinned_run_stride
			     && u32_at(one) == chosen;
			     one += image->pinned_run_stride) {
				seen += 1u;
				if (same_run(one + 5, one[4], data, content,
				             (arm->text_flags & TEXT_CASE_INSENSITIVE)
				             != 0u)) {
					bad = 0;
				}
			}
			/* `want` is how many the packer wrote, and a different number
			 * found here means the IMAGE disagrees with itself rather than
			 * that the message is wrong.
			 *
			 * MALFORMED and not UNSUPPORTED, which is what the member path
			 * answers for the identical condition a few hundred lines
			 * below. The two spellings mean different things -- UNSUPPORTED
			 * is a construct this build does not render, MALFORMED is an
			 * image that does not hold together -- and this is the second.
			 * They diverged because the brief this function was written to
			 * named the wrong one; both are unreachable in a correct image
			 * and both render as `cannot-say` through the harness, so
			 * nothing would have measured the difference later. */
			if ((int64_t)seen != want) {
				return SITU_WALK_MALFORMED;
			}
			if (bad) {
				record(why, chosen, CHECK_PINNED_RUN);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}
	}

	if (values == 0u) {
		return SITU_WALK_OK;
	}
	err = situ_walk_read(image, message, len, shape, chosen, &value);
	if (err == SITU_WALK_UNSUPPORTED) {
		return err;
	}
	if (err != SITU_WALK_OK) {
		/* For a TEXT NUMBER the read IS the digit check -- the parse is
		 * what reads it -- so a failure here is CONSTRAINT and names the
		 * kind, where for any other member the read failed and no check
		 * was reached. The member path a few hundred lines below makes
		 * exactly this distinction, and an arm reported `1` where the
		 * four backends reported `2` until this did too (26.850). */
		uint8_t digits = 0u;

		for (uint32_t c = 0u; c < rows; c++) {
			const uint8_t one = checks[c * image->constraint_stride + 12];

			if (one == CHECK_DIGITS_VALID || one == CHECK_DIGITS_MINIMAL) {
				digits = one;
			}
		}
		record(why, chosen, digits != 0u ? digits : SITU_WALK_NO_CHECK);
		*verdict = digits != 0u ? SITU_WALK_CONSTRAINT : SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}
	const int arm_signed = (arm->flags & FLAG_SIGNED) != 0u;
	const int arm_float  = value_is_float(image, checks, rows);

	for (uint32_t c = 0u; c < rows; c++) {
		const uint8_t *row  = checks + c * image->constraint_stride;
		int64_t        want = i64_at(row + 4);
		uint8_t        kind = row[12];
		int            broken = 0;

		/* A bound over a field: the row holds its program (26.1845). */
		if (kind >= CHECK_MUST_EQ_BY && kind <= CHECK_MAXIMUM_BY) {
			walk_ctx  ctx    = {image, message, len, shape, 0u};
			walk_from anchor = {image, message, len, shape, chosen, 0u};
			int64_t   bound  = 0;

			err = eval_lazy(image, (uint32_t)want, ctx_load, &ctx,
			                remaining_from_member, &anchor, 0, 0, &bound);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				record(why, chosen, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			want = bound;
			kind = (uint8_t)(kind - CHECK_BY);
		}

		switch (kind) {
		case CHECK_MUST_EQ:
			broken = arm_float
			       ? float_breaks(value, arm->element_bits, kind, want)
			       : compare_value(value, arm_signed, want) != 0;
			break;
		case CHECK_MINIMUM:
			broken = arm_float
			       ? float_breaks(value, arm->element_bits, kind, want)
			       : compare_value(value, arm_signed, want) < 0;
			break;
		case CHECK_MAXIMUM:
			broken = arm_float
			       ? float_breaks(value, arm->element_bits, kind, want)
			       : compare_value(value, arm_signed, want) > 0;
			break;
		case CHECK_MUST_BE_ZERO:
			broken = (value != 0u);
			break;
		case CHECK_MUST_BE_ONE:
			/* The WIDTH is in the row, not in the kind: `must_be_one`
			 * means every bit, so a reserved `u4` is compared against
			 * 0xF. The member path says the same thing a few hundred
			 * lines below. */
			broken = compare_value(value, arm_signed, want) != 0;
			break;
		case CHECK_DIGITS_VALID:
			/* The read above has already parsed them; what is left is the
			 * declared domain the row carries -- `radix_max`, which for
			 * `decimal u16 code[3]` is 999 and not 65535. A signed
			 * number's floor is derived from the ceiling, the two being
			 * one number in two's complement. */
			if ((arm->flags & FLAG_SIGNED) != 0u) {
				broken = ((int64_t)value > want
				          || (int64_t)value < -want - 1);
			} else {
				broken = (value > (uint64_t)want);
			}
			break;
		case CHECK_DIGITS_MINIMAL:
			broken = 0;	/* the spelling, asked below */
			break;
		case CHECK_ENUM_KNOWN:
			/* The packer writes this for an arm only since 26.421: an
			 * enum-typed scalar arm did not compile in C++ at all until
			 * 26.420, so no schema could carry one. The four backends
			 * have always emitted the check, so the gap ran their way --
			 * they refused a value both walkers took. */
			broken = !enum_admits(image, (uint32_t)want, (int64_t)value);
			break;
		default:
			continue;	/* not a family this arm's rows are checked for */
		}

		/* `[minimal]`: one spelling per value, read from the BYTES rather
		 * than from the parsed number, which cannot tell `07` from `7`.
		 * The member path's own scan, over the arm's span. */
		if (kind == CHECK_DIGITS_MINIMAL) {
			const uint8_t *digits = NULL;
			uint32_t       count_of = 0u;

			err = minimal_digits(image, message, len, shape, chosen, 0u,
			                     &digits, &count_of);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				record(why, chosen, kind);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
			broken = !spelled(digits, count_of, want, arm_signed);
		}

		if (broken) {
			record(why, chosen, kind);
			*verdict = SITU_WALK_CONSTRAINT;
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_OK;
}

static situ_walk_err counted_run_walk(const element_run *each,
                                      situ_walk_image *elements,
                                      const situ_walk_placement *run,
                                      uint32_t from, int *fits);
static situ_walk_err remaining_run_walk(const element_run *run,
                                        situ_walk_image *elements,
                                        const situ_walk_placement *held,
                                        uint32_t at, int *fits);
static situ_walk_err run_elements_validate(const situ_walk_image *image,
                                           const uint8_t *message,
                                           uint32_t len, uint32_t shape,
                                           uint32_t index, uint32_t depth,
                                           uint32_t from, uint32_t named,
                                           situ_walk_err *verdict,
                                           situ_walk_why *why);

/* Whether `[remaining] max N` leaves bytes before `len` behind its N
 * elements (26.1802), from a start the caller has. `report._past_max`:
 * elements of one size are measured, the others walked, and 0 where one does
 * not measure, `remaining_run_walk` asking whether the run is whole. */
static situ_walk_err past_max(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t index, uint32_t depth,
                              const situ_walk_placement *run, uint32_t at,
                              int *past)
{
	const int       varint = varint_rules(image, index) != NULL;
	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image elements;
	element_run     each   = elements_of(image, message, len, shape, index,
	                                     depth, run->type_struct, handed);
	int64_t         most   = -1;
	uint32_t        rows   = 0u;
	const uint8_t  *checks = check_rows(image, index, &rows);
	situ_walk_err   err;

	*past = 0;
	for (uint32_t c = 0u; c < rows; c++) {
		const uint8_t *row = checks + c * image->constraint_stride;

		if (row[12] == CHECK_ELEMENTS_MAX) {
			most = i64_at(row + 4);
		}
	}
	if (most < 0 || at >= len) {
		return SITU_WALK_OK;
	}
	if (!varint && (run->type_struct >= image->struct_count
	                || u32_at(image->structs
	                          + run->type_struct * image->struct_stride + 8u)
	                   != SITU_WALK_NONE)) {
		*past = run->size_max_bits != SITU_WALK_NONE
		        && (uint64_t)(len - at) * 8u > run->size_max_bits;
		return SITU_WALK_OK;
	}
	if (!varint) {
		err = child_binding(image, message, len, shape, index, depth,
		                    run->type_struct, handed, &elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
	}
	for (int64_t n = 0; n < most && at < len; n++) {
		uint32_t extent = 0u;

		if (varint) {
			uint64_t value = 0u;

			err = situ_walk_varint(image, message, len, index, at, &extent,
			                       &value);
		} else {
			err = hand_element(&each, (uint32_t)n, &elements);
			if (err != SITU_WALK_OK) {
				return err;
			}
			err = struct_extent(&elements, message + at, len - at,
			                    run->type_struct, depth + 1u, &extent);
		}
		if (err != SITU_WALK_OK || extent > len - at) {
			return SITU_WALK_OK;
		}
		if (extent == 0u) {
			break;
		}
		at += extent;
	}
	*past = at < len;
	return SITU_WALK_OK;
}

/* The selected arm's own `validate`, through its own type.
 *
 * Split out because the matched and the default paths reach it the same way
 * and a second copy would be a second thing to be wrong -- `report.
 * _arm_validates` is the same split for the same reason.
 *
 * An arm whose type cannot be MEASURED from its own bytes has no sub-view,
 * so nothing asks whether it fits the frame either: there is nothing to
 * compare against.
 *
 * Measured through the variant MEMBER rather than the arm, because an arm is
 * not in the struct's member chain -- asking for an arm's offset refuses.
 */
/* Whether no backend measures this variant as one length: an arm holding a
 * run of records that say no length, or a struct with no extent of its own;
 * a run of records that do is walked for the variant's (26.1877, 26.1914). Only for such a variant do the four hold what follows it to the
 * frame before the arm's own checks (26.779, `_arm_tails`); asked of every
 * variant here, pcapng's `block` cut a byte short with a nonzero pad in its
 * packet was BOUNDS where the four say CONSTRAINT (26.1236).
 * `report._variant_unmeasured`. A variant stating its size is measured
 * whatever its arms hold: the four hold the tail first only where it states
 * none (26.1683, 26.1738). */
static int variant_unmeasured(const situ_walk_image *image, uint32_t index)
{
	uint32_t            arms = 0u;
	situ_walk_placement variant;

	if (situ_walk_placement_at(image, index, &variant) != SITU_WALK_OK
	    || variant.size_code != SITU_WALK_NONE) {
		return 0;
	}
	if (situ_walk_arms(image, index, &arms) != SITU_WALK_OK) {
		return 0;
	}
	for (uint32_t which = 0u; which < arms; which++) {
		situ_walk_arm       arm;
		situ_walk_placement held;
		const uint8_t      *element;

		if (situ_walk_arm_at(image, index, which, &arm) != SITU_WALK_OK
		    || arm.chosen == SITU_WALK_NONE
		    || situ_walk_placement_at(image, arm.chosen, &held) != SITU_WALK_OK
		    || (held.flags & SITU_WALK_SIZE_FIXED) != 0u
		    || held.type_struct == SITU_WALK_NONE
		    || held.type_struct >= image->struct_count) {
			continue;
		}
		element = image->structs + held.type_struct * image->struct_stride;
		if (held.array_count != SITU_WALK_NONE
		    || held.size_code != SITU_WALK_NONE
		    || held.repeat_code != SITU_WALK_NONE
		    || delimiter_rules(image, arm.chosen) != NULL) {
			if (u32_at(element + 8) == SITU_WALK_NONE
			    && (u32_at(element + 12) & STRUCT_MEASURABLE) == 0u) {
				return 1;
			}
		} else if ((u32_at(element + 12) & STRUCT_MEASURABLE) == 0u) {
			return 1;
		}
	}
	return 0;
}

/* How many bits the struct's own members after `index` take, where every
 * one is fixed-size: `traverse.fixed_tail_bytes`, which is what the four
 * hold to the frame after a variant (26.779). 0 where one is not. */
static int fixed_tail_bits(const situ_walk_image *image, uint32_t shape,
                           uint32_t index, uint64_t *out)
{
	uint32_t first = 0u, count = 0u;
	uint64_t bits  = 0u;

	if (situ_walk_members(image, shape, &first, &count) != SITU_WALK_OK
	    || index < first || index - first >= count) {
		return 0;
	}
	for (uint32_t one = index + 1u; one < first + count; one++) {
		situ_walk_placement held;

		if (situ_walk_placement_at(image, one, &held) != SITU_WALK_OK
		    || (held.flags & SITU_WALK_SIZE_FIXED) == 0u
		    || held.size_bits == SITU_WALK_NONE) {
			return 0;
		}
		bits += held.size_bits;
	}
	*out = bits;
	return 1;
}

static situ_walk_err counted_run_fits(const situ_walk_image *image,
                                      const uint8_t *message, uint32_t len,
                                      uint32_t shape, uint32_t index,
                                      uint32_t depth, int *fits);
static situ_walk_err varint_spelled(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t depth, int *spelled);

/* A varint an arm holds, or a run of them, asked what a member's is: every
 * one whole inside the frame, and in its one spelling where it has one. Only
 * a versioned member is such an arm (26.1792). */
static situ_walk_err arm_varint(const situ_walk_image *image,
                                const uint8_t *message, uint32_t len,
                                uint32_t shape, uint32_t chosen,
                                const situ_walk_placement *arm, uint32_t at,
                                uint32_t depth, situ_walk_err *verdict)
{
	situ_walk_err err  = SITU_WALK_OK;
	int           fine = 1;

	if (varint_rules(image, chosen) == NULL) {
		return SITU_WALK_OK;
	}
	if (arm->array_count == SITU_WALK_NONE
	    && arm->size_code == SITU_WALK_NONE) {
		uint32_t used  = 0u;
		uint64_t value = 0u;

		fine = situ_walk_varint(image, message, len, chosen, at, &used,
		                        &value) != SITU_WALK_BOUNDS;
	} else {
		err = counted_run_fits(image, message, len, shape, chosen, depth,
		                       &fine);
	}
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (!fine) {
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}
	err = varint_spelled(image, message, len, shape, chosen, depth, &fine);
	if (err == SITU_WALK_OK && !fine) {
		*verdict = SITU_WALK_CONSTRAINT;
	}
	return err;
}

/* An arm's elements, each held to what a member's of that type is: an enum's
 * to its names, and packed decimal of whole bytes, one value or a run, to
 * digits. `report._arm_each` is this (26.1790). */
static situ_walk_err arm_each(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t chosen,
                              const situ_walk_placement *arm, uint32_t at,
                              uint32_t depth, situ_walk_err *verdict)
{
	uint32_t       rows   = 0u;
	const uint8_t *checks = check_rows(image, chosen, &rows);
	const uint32_t step   = arm->element_bits / 8u;
	int            fine   = 1;
	situ_walk_err  err    = SITU_WALK_OK;

	if (arm->element_bits == SITU_WALK_NONE || arm->element_bits % 8u != 0u
	    || step == 0u || step > 8u) {
		return SITU_WALK_OK;
	}
	for (uint32_t c = 0u; checks != NULL && c < rows; c++) {
		const uint8_t *row  = checks + c * image->constraint_stride;
		uint32_t       wide = 0u;

		if (row[12] != CHECK_ENUM_EACH) {
			continue;
		}
		err = size_bits_deep(image, message, len, shape, chosen, depth,
		                     &wide);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (at <= len && wide / 8u <= len - at
		    && !enum_each(image, arm, message + at, wide / 8u / step,
		                  (uint32_t)i64_at(row + 4))) {
			fine = 0;
		}
	}
	if (fine && arm->radix_digits * 4u == arm->element_bits) {
		err = bcd_stored_ok(image, message, len, shape, chosen, depth, &fine);
		if (err == SITU_WALK_BOUNDS) {
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
	}
	if (err == SITU_WALK_OK && !fine) {
		*verdict = SITU_WALK_CONSTRAINT;
	}
	return err;
}

/* Whether member `index` is a run held in order. */
static int ordered(const situ_walk_image *image, uint32_t index)
{
	for (uint32_t o = 0u; o < image->ordering_count; o++) {
		if (u32_at(image->orderings + o * image->ordering_stride) == index) {
			return 1;
		}
	}
	return 0;
}

/* Whether a member placed by `at` has a check that reads it, so that a
 * message which does not hold it is BOUNDS: `report._placed_to_be_read`
 * (26.1842). */
static int placed_to_be_read(const situ_walk_image *image, uint32_t index,
                             const situ_walk_placement *held)
{
	uint32_t       rows   = 0u;
	const uint8_t *checks = check_rows(image, index, &rows);

	/* That it is a float is a row, and asks nothing. */
	for (uint32_t c = 0u; checks != NULL && c < rows; c++) {
		if (checks[c * image->constraint_stride + 12] != CHECK_IS_FLOAT) {
			return 1;
		}
	}
	return ordered(image, index)
	       || ((held->text_flags & TEXT_BCD) != 0u
	           && held->array_count == SITU_WALK_NONE
	           && held->size_code == SITU_WALK_NONE);
}

/* Whether each key of an ordered run is above the one before, as the four
 * backends compare it (26.985). A run that is not ordered is, and so is one
 * past the frame, which is refused for that. */
static int ascends(const situ_walk_image *image, const uint8_t *message,
                   uint32_t len, uint32_t index, uint32_t first_byte,
                   uint32_t bytes)
{
	for (uint32_t o = 0u; o < image->ordering_count; o++) {
		const uint8_t *row = image->orderings + o * image->ordering_stride;

		if (u32_at(row) != index) {
			continue;
		}
		const uint32_t step   = u32_at(row + 4);
		const uint32_t key_at = u32_at(row + 8);
		const uint32_t width  = u32_at(row + 12);
		const uint8_t  order  = row[16];
		const int      little = row[17] != 0u;
		const uint32_t element_count = step == 0u ? 0u : bytes / step;

		if (first_byte > len || element_count > (len - first_byte) / (step ? step : 1u)
		    || key_at + width > step || (width > 8u && order != 0u)) {
			break;
		}
		for (uint32_t element = 1u; element < element_count; element++) {
			const uint8_t *prev = message + first_byte + (element - 1u) * step + key_at;
			const uint8_t *next = prev + step;
			int            rank = 0;

			if (order == 0u) {
				for (uint32_t k = 0u; k < width && rank == 0; k++) {
					rank = (int)next[k] - (int)prev[k];
				}
			} else {
				uint64_t a = 0u, b = 0u;
				for (uint32_t k = 0u; k < width; k++) {
					const uint32_t from = little ? width - 1u - k : k;
					a = (a << 8) | prev[from];
					b = (b << 8) | next[from];
				}
				if (order == 2u && width < 8u) {
					const uint64_t sign = (uint64_t)1u << (width * 8u - 1u);
					a = (a ^ sign) - sign;
					b = (b ^ sign) - sign;
				}
				if (order == 2u) {
					rank = (int64_t)b > (int64_t)a ? 1
					       : (int64_t)b < (int64_t)a ? -1 : 0;
				} else {
					rank = b > a ? 1 : b < a ? -1 : 0;
				}
			}
			if (rank <= 0) {
				return 0;
			}
		}
	}
	return 1;
}

static situ_walk_err arm_holds(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index,
                               uint32_t chosen, uint32_t depth,
                               situ_walk_err *verdict,
                               situ_walk_why *why)
{
	uint32_t            at   = 0u;
	uint32_t            wide = 0u;
	uint32_t            arm_type;
	situ_walk_err       err;
	situ_walk_placement arm;

	if (chosen == SITU_WALK_NONE) {
		return SITU_WALK_OK;
	}

	/* AND THE MESSAGE'S OWN VERSION HAS TO REACH IT (26.424). An arm
	 * carrying `[since]` is absent from a message older than that, in
	 * exactly the sense an unselected arm is absent -- so it is nothing to
	 * check rather than something that failed, which is what the member
	 * loop in `validate_deep` already says for an ordinary member: a field
	 * that is not there is not a field that is wrong.
	 *
	 * The four backends fold this into the discriminant test itself, so
	 * their accessor answers VERSION for both reasons at once. This walk
	 * asks separately, because the discriminant has already been matched
	 * by the time the arm is known. */
	{
		const uint8_t *prow  = image->placements
		                       + chosen * image->placement_stride;
		const uint16_t since = u16_at(prow + 44u);

		if (since != 0u) {
			uint32_t carries = SITU_WALK_NONE;
			uint64_t version = 0u;

			for (uint32_t v = 0u; v < image->version_count; v++) {
				const uint8_t *row = image->versions
				                     + v * image->version_stride;
				if (u32_at(row) == shape) {
					carries = u32_at(row + 4);
					break;
				}
			}
			if (carries == SITU_WALK_NONE) {
				return SITU_WALK_UNSUPPORTED;
			}
			err = situ_walk_read(image, message, len, shape, carries,
			                     &version);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			if (version < (uint64_t)since) {
				return SITU_WALK_OK;	/* not in this message */
			}
		}
	}

	if (situ_walk_placement_at(image, chosen, &arm) != SITU_WALK_OK) {
		return SITU_WALK_UNSUPPORTED;
	}
	arm_type = arm.type_struct;
	/* An arm whose type cannot be measured from its own bytes has no
	 * sub-view, so nothing asks whether it fits either -- there is nothing
	 * to compare against. Every OTHER arm gets the fit check below,
	 * including one that is a plain run rather than a struct: returning
	 * early for those is what let `dnsname.label` declaring three bytes of
	 * text over one answer OK here, where the Python walk and the C
	 * backend both answer BOUNDS. */
	if (arm_type != SITU_WALK_NONE
	                && (arm_type >= image->struct_count
	                    || (u32_at(image->structs
	                               + arm_type * image->struct_stride + 12u)
	                        & STRUCT_MEASURABLE) == 0u)) {
		return SITU_WALK_OK;
	}

	/* AN ARM PLACED BY `at` (26.1044) is where the message puts it, not
	 * where the variant sits: the variant measures it as nothing, and the
	 * struct is validated over its own extent from that offset, from the
	 * root and bounded by the message -- as a located nested member is
	 * (26.1043). This is how a chain ends on a sentinel.
	 *
	 * One that does not fit is the VARIANT's refusal, as an arm past the
	 * frame is below and in the Python walk (26.1237). These named the arm,
	 * and the first `at` chain in the corpus to point past the message --
	 * `edges.linked_list` -- had the two walks name different members. */
	if (arm.located_code != SITU_WALK_NONE && arm_type != SITU_WALK_NONE
	    && image->root != NULL) {
		int64_t         values[SITU_WALK_ARGUMENTS_MAX];
		situ_walk_image placed;
		walk_ctx        ctx   = {image, message, len, shape, depth};
		int64_t         where = 0;
		uint32_t        reach = 0u;

		err = situ_walk_eval(image, arm.located_code, ctx_load, &ctx,
		                     (int64_t)len, &where);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || where < 0
		    || (uint64_t)where > image->root_len) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		err = child_binding(image, message, len, shape, chosen, depth,
		                    arm_type, values, &placed);
		if (err != SITU_WALK_OK) {
			return err;
		}
		err = struct_extent(&placed, image->root + where,
		                    image->root_len - (uint32_t)where, arm_type,
		                    depth + 1u, &reach);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK
		    || reach > image->root_len - (uint32_t)where) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		return validate_deep(&placed, image->root + where, reach, arm_type,
		                     depth + 1u, verdict, why);
	}

	err = situ_walk_offset_bits(image, message, len, shape, index, &at);
	if (err == SITU_WALK_UNSUPPORTED) {
		return err;
	}
	if (err != SITU_WALK_OK) {
		record(why, index, SITU_WALK_NO_CHECK);
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}
	err = situ_walk_size_bits(image, message, len, shape, index, &wide);
	if (err == SITU_WALK_UNSUPPORTED) {
		return err;
	}
	if (err != SITU_WALK_OK) {
		record(why, index, SITU_WALK_NO_CHECK);
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}
	/* In 64 bits. wasm's `section` over `ff ff ff ff ff 01` hands its
	 * default arm a size of 0x1FFFFFFF, a width of 0xFFFFFFF8 bits, and
	 * in 32 the offset added to it wrapped to a few bytes that "fit": the
	 * message was clean here and BOUNDS in the readers (26.1161, found by
	 * `make fuzz-walker-c-differ`). */
	if (at / 8u > len || ((uint64_t)at + wide + 7u) / 8u > len) {
		record(why, index, SITU_WALK_NO_CHECK);
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}
	/* What follows the variant, before a single nested arm's own checks,
	 * as the four order it: a variant they cannot measure has the fixed
	 * members after it held to the frame arm by arm (26.779) before that
	 * arm is validated, so `edges.hands_on_arms` with `after` past the
	 * frame is BOUNDS there, and was VERSION here from an error arm inside
	 * the arm (26.1163). Runs keep their own order: elements first. Only
	 * a variant they cannot measure (26.1236). */
	if (arm_type != SITU_WALK_NONE && arm.size_code == SITU_WALK_NONE
	    && arm.array_count == SITU_WALK_NONE
	    && arm.repeat_code == SITU_WALK_NONE
	    && delimiter_rules(image, chosen) == NULL
	    && variant_unmeasured(image, index)) {
		uint64_t trailing = 0u;

		if (fixed_tail_bits(image, shape, index, &trailing)
		    && (uint64_t)at + wide + trailing > (uint64_t)len * 8u) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
	}
	/* A `[remaining]` run of fixed elements wider than a byte is whole
	 * elements, as 26.736 holds a struct's own such run to: its frame is
	 * the variant's stated size (26.1164) or what is left. All six readers
	 * accepted `body[3]` over one two-byte pair and a stray byte, and then
	 * the same at the end of a frame (26.1534). */
	if (arm.size_code != SITU_WALK_NONE
	    && size_code_is_bytes(image, arm.size_code)
	    && arm.array_count == SITU_WALK_NONE
	    && arm.element_bits != SITU_WALK_NONE && arm.element_bits > 8u
	    && wide % arm.element_bits != 0u) {
		record(why, index, SITU_WALK_NO_CHECK);
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}

	/* And an arm takes no more than the size its variant states (26.1573):
	 * a number, or a run of them however it is counted, or a counted run of
	 * records of one size (26.1916). One that runs to the frame's end takes
	 * what there is, and records that vary are walked for it. */
	{
		situ_walk_placement variant;

		if (situ_walk_placement_at(image, index, &variant) == SITU_WALK_OK
		    && variant.size_code != SITU_WALK_NONE
		    && (arm_type == SITU_WALK_NONE
		        || (arm.element_bits != SITU_WALK_NONE
		            && (arm.size_code != SITU_WALK_NONE
		                || arm.array_count != SITU_WALK_NONE)))
		    && arm.kind <= 1u
		    && arm.repeat_code == SITU_WALK_NONE
		    && arm.located_code == SITU_WALK_NONE
		    && member_since(image, chosen) == 0u
		    && delimiter_rules(image, chosen) == NULL
		    && varint_rules(image, chosen) == NULL
		    && (arm.size_code == SITU_WALK_NONE
		        || arm.array_count != SITU_WALK_NONE
		        || !size_code_is_bytes(image, arm.size_code))) {
			uint32_t takes = 0u;

			if (situ_walk_size_bits(image, message, len, shape, chosen,
			                        &takes) == SITU_WALK_OK
			    && takes > wide) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}
	}

	/* A VARIANT THAT STATES ITS SIZE frames its arm (26.1040): a run in
	 * it ends where the variant does, not where the frame does. Walked to
	 * the frame's end, an element running past the variant read the bytes
	 * after it as its own and validated clean, where the four backends
	 * now refuse it (openmlx4's MFA MAP, 2026-11-19). `wide` is the
	 * variant's own size, read from its program, and everything the walk
	 * below reads of the struct lies before the variant's end. */
	{
		situ_walk_placement variant;

		if (situ_walk_placement_at(image, index, &variant) == SITU_WALK_OK
		    && variant.size_code != SITU_WALK_NONE) {
			len = (uint32_t)(((uint64_t)at + wide + 7u) / 8u);
		}
	}

	/* A `[remaining] max N` run in the arm, whose frame `len` now is
	 * (26.1803). */
	{
		int past = 0;

		err = past_max(image, message, len, shape, chosen, depth, &arm,
		               at / 8u, &past);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (past) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
	}

	/* A struct-typed arm carries its own constraints and its own validator
	 * is what knows them. A SCALAR or byte-run arm has no validator to
	 * descend into and its own rows are what say whether it holds -- asking
	 * nothing was 26.417's gap, and it is why json's `yes` arm, pinned to
	 * `[must_eq = "rue"]`, accepted `txyz` for as long as the file existed. */
	/* A refusal of the arm's own names the variant, and no check: the
	 * readers group an arm's refusals under the variant (26.790) and the
	 * Python walk records them so (26.1237, 26.1686). DHCP's overload
	 * option past its `[max]` was `value_overload` with `max` here and
	 * `value` there (26.1740). */
	if (arm_type == SITU_WALK_NONE) {
		err = arm_varint(image, message, len, shape, chosen, &arm, at / 8u,
		                 depth, verdict);
		if (err == SITU_WALK_OK && *verdict == SITU_WALK_OK) {
			err = arm_constraints(image, message, len, shape, chosen, &arm,
			                      verdict, why);
		}
		if (err == SITU_WALK_OK && *verdict == SITU_WALK_OK) {
			err = arm_each(image, message, len, shape, chosen, &arm, at / 8u,
			               depth, verdict);
		}
		if (err == SITU_WALK_OK && *verdict != SITU_WALK_OK) {
			record(why, index, SITU_WALK_NO_CHECK);
		}
		return err;
	}
	/* A RUN of records in the arm is not one record: it was validated as
	 * its first element, and a later one overrunning the frame went unseen
	 * while the variant's size, walked and clamped, still fit. Every
	 * element is held to the frame instead, as the four backends' `check`
	 * walks it (26.689), and then validated through its own type
	 * (26.790). */
	if ((arm.size_code != SITU_WALK_NONE
	     || arm.array_count != SITU_WALK_NONE)
	    && arm.element_bits != SITU_WALK_NONE) {
		/* Fixed records: the variant's size held them to the frame, and
		 * each is validated through its own type (26.790). */
		return run_elements_validate(image, message, len, shape, chosen,
		                             depth, at / 8u, index, verdict, why);
	}
	if (arm.size_code != SITU_WALK_NONE
	    && arm.element_bits == SITU_WALK_NONE) {
		int fits = 1;

		/* A `[remaining]` run states BYTES, not a count: walked as a count
		 * it reached for a second record in `01 00 01 05`, where the one
		 * record is the whole frame, and refused a message every backend
		 * accepts. It walks to the frame's end instead (26.783). */
		/* What the arm hands each element (0068). */
		int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
		situ_walk_image elements;
		err = child_binding(image, message, len, shape, chosen, depth,
		                    arm.type_struct, handed, &elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
		const element_run run = elements_of(image, message, len, shape,
		                                    chosen, depth, arm.type_struct,
		                                    handed);
		if (size_code_is_bytes(image, arm.size_code)) {
			err = remaining_run_walk(&run, &elements, &arm, at / 8u, &fits);
		} else {
			err = counted_run_walk(&run, &elements, &arm, at / 8u, &fits);
		}
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || !fits) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		return run_elements_validate(image, message, len, shape, chosen,
		                             depth, at / 8u, index, verdict, why);
	}
	/* And a run that a condition or a terminator ends, which carries
	 * neither a count nor a size program: it was validated as its first
	 * record, so a cut `kv` in `kv kvs[] until "\n"` was a missing
	 * delimiter where the four hold only the run's reach to the frame --
	 * which the variant's size above already did (26.785). */
	if (arm.repeat_code != SITU_WALK_NONE
	    || delimiter_rules(image, chosen) != NULL) {
		/* And a frame that stops before its terminator cut it short
		 * (26.926). */
		uint32_t       rows   = 0u;
		const uint8_t *checks = check_rows(image, chosen, &rows);

		for (uint32_t c = 0u; c < rows; c++) {
			if (checks[c * image->constraint_stride + 12]
			                != CHECK_TERMINATED) {
				continue;
			}
			uint32_t count = 0u;
			uint32_t bytes = 0u;
			uint32_t took  = 0u;
			int      ended = 0;
			if (arm.repeat_code != SITU_WALK_NONE) {
				err = while_walk(image, message, len, shape, chosen, depth,
				                 &count, &bytes, &ended);
				/* A row of 1 is `| end`: reaching the frame's end ended
				 * the run as well (26.927). */
				if (err == SITU_WALK_OK && !ended
				                && i64_at(&checks[c * image->constraint_stride
				                                  + 4u]) == 1
				                && at / 8u + bytes >= len) {
					ended = 1;
				}
			} else {
				err = record_run_walk(image, message, len, shape, chosen,
				                      depth, &count, &bytes, &took);
				ended = took != 0u;
			}
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK || !ended) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = err != SITU_WALK_OK ? SITU_WALK_BOUNDS
				                               : SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}
		return run_elements_validate(image, message, len, shape, chosen,
		                             depth, at / 8u, index, verdict, why);
	}
	/* What the arm hands its struct (0068). */
	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image bound;
	err = child_binding(image, message, len, shape, chosen, depth,
	                    arm_type, handed, &bound);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* The arm's own span and not the rest of the frame, as `report.py` and
	 * the four backends frame it. Handing it the frame let the arm's floor
	 * pass on bytes past the arm, so `["` measured a one-byte array and
	 * validated it: an accepted message every other reader refuses. */
	{
		const uint32_t flags = u32_at(image->structs
		                              + arm_type * image->struct_stride + 12u);
		situ_walk_placement variant;
		/* A variant stating its size is the arm's window whatever the
		 * arm's own type would run to (26.1040). */
		const int      sized = situ_walk_placement_at(image, index, &variant)
		                       == SITU_WALK_OK
		                       && variant.size_code != SITU_WALK_NONE;
		const uint32_t span  = (flags & STRUCT_TO_THE_END) != 0u && !sized
		                     ? len - at / 8u : wide / 8u;
		const uint32_t least = image->struct_stride >= 20u
		                     ? u32_at(image->structs
		                              + arm_type * image->struct_stride + 16u)
		                     : SITU_WALK_NONE;

		/* Named here, as `report.py` names it: inside, the struct has no
		 * member to blame for being short. */
		if (least != SITU_WALK_NONE && wide < least) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		return validate_deep(&bound, message + at / 8u, span, arm_type,
		                     depth + 1u, verdict, why);
	}
}

/* The arm's own checks, and then the order its keys are held to. */
static situ_walk_err arm_validates(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t index,
                                   uint32_t chosen, uint32_t depth,
                                   situ_walk_err *verdict,
                                   situ_walk_why *why)
{
	uint32_t      at   = 0u;
	uint32_t      wide = 0u;
	situ_walk_err err  = arm_holds(image, message, len, shape, index, chosen,
	                               depth, verdict, why);

	if (err != SITU_WALK_OK || *verdict != SITU_WALK_OK
	    || image->ordering_count == 0u || chosen == SITU_WALK_NONE
	    || arm_predates(image, message, len, shape, chosen)) {
		return err;
	}
	err = offset_bits_deep(image, message, len, shape, chosen, depth, &at);
	if (err == SITU_WALK_OK) {
		err = size_bits_deep(image, message, len, shape, chosen, depth, &wide);
	}
	if (err == SITU_WALK_OK) {
		situ_walk_placement arm;

		err = situ_walk_placement_at(image, chosen, &arm);
		if (err == SITU_WALK_OK) {
			read_from(image, &arm, &message, &len);
			if (arm.located_code != SITU_WALK_NONE
			    && ordered(image, chosen)
			    && (at / 8u > len || wide / 8u > len - at / 8u)) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}
	}
	if (err == SITU_WALK_OK
	    && !ascends(image, message, len, chosen, at / 8u, wide / 8u)) {
		record(why, index, SITU_WALK_NO_CHECK);
		*verdict = SITU_WALK_CONSTRAINT;
	}
	return err;
}


/* Whether the discriminant names an arm, and whether that arm validates.
 *
 * `report._arm_selects` is what this mirrors, down to the two jobs behind
 * one check. The FIRST is `default: error` (14.5): a value naming no arm is
 * a message this build cannot read, which is VERSION and not CONSTRAINT.
 * The SECOND is the arm itself -- whichever one the discriminant reaches
 * carries its own constraints, and dropping that job with the first is how
 * json's `yes` arm, which pins `[must_eq = "rue"]`, accepted `txyz`.
 *
 * `permissive` is the constraint's value: 1 where the schema wrote
 * `default: <member>`, so no discriminant can be wrong, and 0 where an
 * unmatched value is a refusal. It says nothing about the second job.
 *
 * This walker declined every struct holding a variant until now, because
 * CHECK_ARM_SELECTED was a kind it did not render -- honest, and it meant
 * the two walkers could not be compared about a variant at all. Sixteen
 * structs across the corpus were in that state.
 */
static situ_walk_err arm_selects(const situ_walk_image *image,
                                 const uint8_t *message, uint32_t len,
                                 uint32_t shape, uint32_t index,
                                 uint32_t depth, int permissive,
                                 situ_walk_err *verdict,
                                 situ_walk_why *why)
{
	uint32_t       count = 0u;
	const uint8_t *rows  = arm_rows(image, index, &count);
	uint32_t       fallback = SITU_WALK_NONE;
	int            taken    = 0;	/* a default that is not `error` */
	uint32_t       selects;
	uint64_t       value = 0u;
	situ_walk_err  err;

	if (rows == NULL || count == 0u) {
		return SITU_WALK_OK;	/* no arms here: nothing to select */
	}
	selects = u32_at(rows + 16);
	if (selects == SITU_WALK_NONE) {
		return SITU_WALK_OK;	/* no discriminant in this image */
	}

	/* Unlike `variant_bits`, a refused read is NOT absorbed into zero
	 * here. There it keeps a struct measurable, which is what the four
	 * backends do; here the question is whether the message is well
	 * formed, and a discriminant the frame does not reach is a short
	 * frame. `report._arm_selects` answers BOUNDS for the same read. */
	if (selects == SITU_WALK_REMAINING) {
		err = remaining_at(image, message, len, shape, index, depth, &value);
	} else {
		int run = 0;

		err = run_word(image, message, len, shape, selects, &value, &run);
		if (!run) {
			err = read_deep(image, message, len, shape, selects,
			                depth + 1u, &value);
		}
	}
	if (err == SITU_WALK_UNSUPPORTED) {
		return err;
	}
	if (err != SITU_WALK_OK) {
		record(why, index, SITU_WALK_NO_CHECK);
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}

	for (uint32_t i = 0u; i < count; i++) {
		const uint8_t *row    = rows + i * image->arm_stride;
		const uint32_t chosen = u32_at(row + 4);
		const int64_t  when   = i64_at(row + 8);
		const uint8_t  flags  = row[20];

		if ((flags & ARM_DEFAULT) != 0u) {
			if ((flags & ARM_ERROR) == 0u) {
				fallback = chosen;
				taken    = 1;
			}
			continue;	/* the default arm names no case */
		}
		if ((uint64_t)when != value) {
			continue;
		}
		if ((flags & ARM_ERROR) != 0u) {
			record(why, index, CHECK_ARM_SELECTED);
			*verdict = SITU_WALK_VERSION;
			return SITU_WALK_OK;
		}
		return arm_validates(image, message, len, shape, index, chosen,
		                     depth, verdict, why);
	}

	/* No `case` matched. `default: <member>` is not a refusal, and the
	 * member it selects is the one that has to validate. */
	if (permissive && fallback != SITU_WALK_NONE) {
		return arm_validates(image, message, len, shape, index, fallback,
		                     depth, verdict, why);
	}
	/* `default: opaque` selects no member and takes any value, so the one
	 * question left is whether the variant's own length fits the frame
	 * (26.1100). It read as `error` here, as it did in every reader. */
	if (permissive && taken) {
		uint32_t at = 0u, wide = 0u;

		err = offset_bits_deep(image, message, len, shape, index, depth,
		                       &at);
		if (err == SITU_WALK_OK) {
			err = size_bits_deep(image, message, len, shape, index,
			                     depth, &wide);
		}
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || (uint64_t)at + wide
		                > (uint64_t)len * 8u) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
		}
		return SITU_WALK_OK;
	}
	record(why, index, CHECK_ARM_SELECTED);
	*verdict = SITU_WALK_VERSION;
	return SITU_WALK_OK;
}



situ_walk_err situ_walk_validate(const situ_walk_image *image,
                                 const uint8_t *message, uint32_t len,
                                 uint32_t shape, situ_walk_err *verdict)
{
	situ_walk_image rooted = *image;

	rooted.root     = message;
	rooted.root_len = len;
	return validate_deep(&rooted, message, len, shape, 0u, verdict, NULL);
}

situ_walk_err situ_walk_failed_check(const situ_walk_image *image,
                                     const uint8_t *message, uint32_t len,
                                     uint32_t shape, situ_walk_err *verdict,
                                     situ_walk_why *why)
{
	/* Poisoned before the walk rather than after it: a refusal that records
	 * nothing and a struct that validates must not read alike, which is what
	 * `SITU_WALK_NONE` and the no-check sentinel say. */
	if (why != NULL) {
		why->placement = SITU_WALK_NONE;
		why->check     = SITU_WALK_NO_CHECK;
	}
	{
		situ_walk_image rooted = *image;
		situ_walk_err   err;

		rooted.root     = message;
		rooted.root_len = len;
		err = validate_deep(&rooted, message, len, shape, 0u, verdict, why);
		/* And again after it, where the struct validates: a check that
		 * refused on the way and was then not the answer -- an open
		 * CBOR array's run recording `terminated` before its break
		 * byte ended it -- leaves its identity behind, and 38 of the
		 * corpus's 234 accepted vectors came back naming one
		 * (26.1234). `report.failed_check` answers CLEAN from the
		 * verdict whatever was recorded, and so does this. */
		if (err == SITU_WALK_OK && *verdict == SITU_WALK_OK && why != NULL) {
			why->placement = SITU_WALK_NONE;
			why->check     = SITU_WALK_NO_CHECK;
		}
		return err;
	}
}

/* Whether every element a counted run declares is inside the frame.
 *
 * The sixth implementation of this verdict, and the fifth and sixth were the
 * ones nobody enumerated: a run's SPAN is how far it reached, which is what
 * places the member after it, and a walk that gave up early reaches less. So
 * nine bytes whose one element declared 203 compared 8 against 0 and
 * validated clean, here and in all four backends (26.676).
 *
 * A separate walk rather than a flag on the span, for the reason the
 * generated code gives: a span is summed into the enclosing struct's extent,
 * so a value meaning "does not fit" wraps when added.
 *
 * A ZERO extent answers yes. It is a `[depth]`/`[limit]` cap or a degenerate
 * element rather than a short frame, and a message past the cap is refused by
 * the nesting answer instead -- which is why this cannot simply ask whether
 * the walk placed `count` elements.
 */
/* Defined with the evaluator, whose opcode macros it reads. */
static int size_code_is_bytes(const situ_walk_image *image, uint32_t code_at);

/* Whether a bare `x[remaining]` run is whole elements to the frame's end.
 *
 * Every reader divided or walked and dropped what was left: `u16
 * v[remaining]` over three bytes was one element, and a string in mqtt's
 * `filters[remaining]` claiming five bytes with two present was no element
 * at all -- both validated clean, here and in all four backends (26.736). A
 * record run walks to the end, which serves a fixed element as well as a
 * variable one; a scalar run asks whether its width divides what is left.
 * The walk's other answers are `counted_run_fits`' and for its reasons. */
/* Whether a struct can be no bytes at all. A varint the frame cuts short
 * measures zero, so anywhere else a zero means the frame fell short. */
static int struct_may_be_empty(const situ_walk_image *image, uint32_t shape)
{
	return shape >= image->struct_count
	       || (u32_at(image->structs + shape * image->struct_stride + 16u) == 0u
	           && (u32_at(image->structs + shape * image->struct_stride + 12u)
	               & STRUCT_NEVER_EMPTY) == 0u);
}

static situ_walk_err remaining_run_fits(const situ_walk_image *image,
                                        const uint8_t *message, uint32_t len,
                                        uint32_t shape, uint32_t index,
                                        uint32_t depth,
                                        const situ_walk_placement *held,
                                        int *fits)
{
	uint32_t at = 0u;
	situ_walk_err err = offset_bits_deep(image, message, len, shape, index,
	                                     depth, &at);

	if (err != SITU_WALK_OK) {
		return err;
	}

	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image elements;
	err = child_binding(image, message, len, shape, index, depth,
	                    held->type_struct, handed, &elements);
	if (err != SITU_WALK_OK) {
		return err;
	}
	const element_run run = elements_of(image, message, len, shape, index,
	                                    depth, held->type_struct, handed);

	return remaining_run_walk(&run, &elements, held, at / 8u, fits);
}

/* `remaining_run_fits`' walk, from a start the caller has: a run in a
 * variant arm starts where its variant does (26.783). */
static situ_walk_err remaining_run_walk(const element_run *run,
                                        situ_walk_image *elements,
                                        const situ_walk_placement *held,
                                        uint32_t at, int *fits)
{
	const uint8_t *message = run->message;
	const uint32_t len     = run->len;
	const uint32_t depth   = run->depth;
	uint32_t       n       = 0u;
	situ_walk_err  err;

	if (held->type_struct == SITU_WALK_NONE) {
		const uint32_t bits = held->element_bits;

		if (bits != SITU_WALK_NONE && bits % 8u == 0u && bits > 8u) {
			*fits = (len > at ? len - at : 0u) % (bits / 8u) == 0u;
		}
		return SITU_WALK_OK;
	}

	while (at < len) {
		uint32_t extent = 0u;

		err = hand_element(run, n, elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
		n++;
		err = struct_extent(elements, message + at, len - at,
		                    held->type_struct, depth + 1u, &extent);
		if (err == SITU_WALK_UNSUPPORTED) {
			return SITU_WALK_OK;
		}
		if (err != SITU_WALK_OK) {
			*fits = 0;
			return SITU_WALK_OK;
		}
		if (extent == 0u) {
			*fits = struct_may_be_empty(elements, held->type_struct);
			return SITU_WALK_OK;
		}
		if (extent > len - at) {
			*fits = 0;
			return SITU_WALK_OK;
		}
		at += extent;
	}
	return SITU_WALK_OK;
}

/* Whether a `minimal` varint, or each of a run, is in its one spelling
 * (26.1572): asked once the member is known to be whole. */
static situ_walk_err varint_spelled(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t index,
                                    uint32_t depth, int *spelled)
{
	const uint8_t      *rules = varint_rules(image, index);
	situ_walk_placement held;
	uint32_t            from = 0u;
	uint32_t            bits = 0u;
	situ_walk_err       err;

	*spelled = 1;
	if (rules == NULL || (rules[10] & VARINT_MINIMAL) == 0u) {
		return SITU_WALK_OK;
	}
	err = situ_walk_placement_at(image, index, &held);
	if (err == SITU_WALK_OK) {
		err = offset_bits_deep(image, message, len, shape, index, depth,
		                       &from);
	}
	if (err != SITU_WALK_OK) {
		return err;
	}
	from /= 8u;
	if (held.array_count != SITU_WALK_NONE
	    || held.size_code != SITU_WALK_NONE) {
		err = varint_run_bits(image, message, len, shape, index, depth,
		                      from, &bits, NULL, NULL);
		if (err != SITU_WALK_OK) {
			return err;
		}
	} else {
		bits = 8u;	/* the one, wherever it ends */
	}
	for (uint32_t at = from; at < from + bits / 8u;) {
		uint32_t used = 0u;
		uint64_t raw  = 0u;

		if (decode_varint(message, len, at, rules[8], rules[9],
		                  (rules[10] & VARINT_BIG) != 0u, &used, &raw)
		    != SITU_WALK_OK || used == 0u) {
			return SITU_WALK_OK;	/* whole was asked before */
		}
		if (varint_admissible(rules, used, raw) != SITU_WALK_OK) {
			*spelled = 0;
			return SITU_WALK_OK;
		}
		at += used;
	}
	return SITU_WALK_OK;
}

static situ_walk_err counted_run_fits(const situ_walk_image *image,
                                      const uint8_t *message, uint32_t len,
                                      uint32_t shape, uint32_t index,
                                      uint32_t depth, int *fits)
{
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);
	uint32_t from = 0u;

	*fits = 1;
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* A run of VARINTS, which the condition below lets through for having
	 * no element struct -- so `{ 3, 0x01, 0x01 }` against `uvar v[n]`
	 * validated clean with two of three elements present, here and in all
	 * four backends (26.735). The span walk already counts what it placed;
	 * this asks it whether that was all of them -- and of the bare
	 * `[remaining]` form, whether it reached the frame's end (26.742). */
	/* `[remaining]` placed by `at` is to the message's end, which a
	 * struct's own check says nothing of (26.1829). */
	if (held.located_code != SITU_WALK_NONE
	    && size_code_is_bytes(image, held.size_code)) {
		return SITU_WALK_OK;
	}
	if (varint_rules(image, index) != NULL
	    && (held.array_count != SITU_WALK_NONE
	        || held.size_code != SITU_WALK_NONE)) {
		uint32_t reach = 0u;

		err = offset_bits_deep(image, message, len, shape, index, depth,
		                       &from);
		if (err != SITU_WALK_OK) {
			return err;
		}
		return varint_run_bits(image, message, len, shape, index, depth,
		                       from / 8u, &reach, fits, NULL);
	}
	/* A bare `x[remaining]` states BYTES rather than a count, so it is not
	 * walked to a count below -- mqtt's `filters[remaining]` refused a
	 * message every backend accepts when it was (26.676). It has its own
	 * question: whether the frame is whole elements (26.736). */
	if (varint_rules(image, index) == NULL
	    && size_code_is_bytes(image, held.size_code)) {
		return remaining_run_fits(image, message, len, shape, index, depth,
		                          &held, fits);
	}
	if (held.size_code == SITU_WALK_NONE
	    || held.type_struct == SITU_WALK_NONE) {
		return SITU_WALK_OK;
	}
	err = offset_bits_deep(image, message, len, shape, index, depth, &from);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* Records of ONE size: the count times that size has to fit. This
	 * answered yes for every such run, so `{ u8 n; pt r[n]; }` declaring
	 * two records over one validated clean in both walkers while the four
	 * refused it -- their "length the message declares has to fit"
	 * (26.793). */
	if (held.element_bits != SITU_WALK_NONE) {
		walk_ctx ctx   = {image, message, len, shape, depth};
		int64_t  count = 0;
		const uint32_t start = from / 8u;

		err = situ_walk_eval(image, held.size_code, length_load, &ctx,
		                     (int64_t)(len > start ? len - start : 0u),
		                     &count);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (count < 0) {
			count = 0;
		}
		if (start > len || (uint64_t)count * (held.element_bits / 8u)
		                   > (uint64_t)(len - start)) {
			*fits = 0;
		}
		return SITU_WALK_OK;
	}
	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image elements;
	err = child_binding(image, message, len, shape, index, depth,
	                    held.type_struct, handed, &elements);
	if (err != SITU_WALK_OK) {
		return err;
	}
	const element_run run = elements_of(image, message, len, shape, index,
	                                    depth, held.type_struct, handed);

	return counted_run_walk(&run, &elements, &held, from / 8u, fits);
}

/* `counted_run_fits`' walk, from a start the caller has: a run in a variant
 * arm starts where its variant does, and an arm is not in the member chain
 * an offset is asked of (26.689). */
static situ_walk_err counted_run_walk(const element_run *each,
                                      situ_walk_image *elements,
                                      const situ_walk_placement *run,
                                      uint32_t from, int *fits)
{
	const situ_walk_image *image   = each->image;
	const uint8_t         *message = each->message;
	const uint32_t         len     = each->len;
	const uint32_t         depth   = each->depth;
	situ_walk_err          err;
	uint32_t at;
	int64_t  count = 0;
	int64_t  i;

	*fits = 1;
	{
		walk_ctx ctx = {image, message, len, each->shape, depth};

		err = situ_walk_eval(image, run->size_code, length_load, &ctx,
		                     (int64_t)(len > from ? len - from : 0u), &count);
		if (err != SITU_WALK_OK) {
			return err;
		}
	}
	if (count < 0) {
		count = 0;
	}

	at = from;
	for (i = 0; i < count; i++) {
		uint32_t extent = 0u;

		if (!element_starts(each, at)) {
			*fits = 0;
			return SITU_WALK_OK;
		}
		err = hand_element(each, (uint32_t)i, elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
		err = struct_extent(elements, message + at, len - at,
		                    run->type_struct, depth + 1u, &extent);
		if (err == SITU_WALK_UNSUPPORTED) {
			/* This build cannot measure the element, which is what the
			 * walk propagates rather than reporting as a short run.
			 * Nothing to say about the frame either. */
			return SITU_WALK_OK;
		}
		if (err != SITU_WALK_OK) {
			/* The frame does not reach it, which IS the frame's doing and
			 * is what this exists to report -- `walk.py` treats the same
			 * failure the same way. */
			*fits = 0;
			return SITU_WALK_OK;
		}
		if (extent == 0u && (each->says & ARGUMENT_PASSES) != 0u) {
			if (passes_empty(each, (uint32_t)i)) {
				continue;
			}
			*fits = 0;
			return SITU_WALK_OK;
		}
		if (extent == 0u) {
			*fits = struct_may_be_empty(elements, run->type_struct);
			return SITU_WALK_OK;
		}
		if (extent > len - at) {
			*fits = 0;
			return SITU_WALK_OK;
		}
		at += extent;
	}
	return SITU_WALK_OK;
}

/* Whether a struct's validator is one this walks a run's elements into:
 * not one naming itself, which declares `[depth]`, and not one taking
 * arguments -- the four backends decline both (26.789). */
static int element_validatable(const situ_walk_image *image, uint32_t shape)
{
	uint32_t first = 0u;
	uint32_t count = 0u;

	if (situ_walk_members(image, shape, &first, &count) != SITU_WALK_OK) {
		return 0;
	}
	for (uint32_t i = first; i < first + count; i++) {
		situ_walk_placement one;

		if (situ_walk_placement_at(image, i, &one) != SITU_WALK_OK
		    || (one.text_flags & SITU_WALK_PARAMETER) != 0u) {
			return 0;
		}
	}
	return 1;
}

/* Whether this shape states a `[depth]`, so a cycle reaches it. */
static int has_depth(const situ_walk_image *image, uint32_t shape)
{
	for (uint32_t i = 0u; i < image->depth_count; i++) {
		if (u32_at(image->depths + (size_t)i * image->depth_stride) == shape) {
			return 1;
		}
	}
	return 0;
}

/* The struct a run of bytes at `index` holds, or SITU_WALK_NONE. */
static uint32_t held_struct(const situ_walk_image *image, uint32_t index)
{
	for (uint32_t h = 0u; h < image->holds_count; h++) {
		const uint8_t *row = image->holds + h * image->holds_stride;

		if (u32_at(row) == index) {
			return u32_at(row + 4);
		}
	}
	return SITU_WALK_NONE;
}

/* Answer SITU_WALK_UNSUPPORTED where a cycle through a run of bytes nests too
 * far: `report._nesting_within`, for its reason. The generated `nesting`,
 * asked where `check` asks it, because nothing measures a `[holds]` run's
 * interior. Everything but this build's ceiling means the walk stops here. */
static situ_walk_err nesting_within(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t depth)
{
	if (depth > depth_ceiling(image, shape)) {
		return SITU_WALK_UNSUPPORTED;
	}
	uint32_t first = 0u;
	uint32_t total = 0u;

	if (situ_walk_members(image, shape, &first, &total) != SITU_WALK_OK) {
		return SITU_WALK_OK;
	}
	for (uint32_t index = first; index < first + total; index++) {
		situ_walk_placement one;

		if (situ_walk_placement_at(image, index, &one) != SITU_WALK_OK) {
			continue;
		}
		const uint32_t framed = held_struct(image, index);
		const uint32_t child  = framed != SITU_WALK_NONE ? framed
		                                                 : one.type_struct;
		uint32_t       start  = 0u;

		if (child == SITU_WALK_NONE || !has_depth(image, child)) {
			continue;
		}
		situ_walk_err err = offset_bits_deep(image, message, len, shape,
		                                     index, depth, &start);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK || start % 8u || start / 8u > len) {
			continue;
		}
		start /= 8u;

		if (framed != SITU_WALK_NONE) {
			uint32_t wide = 0u;

			err = size_bits_deep(image, message, len, shape, index, depth,
			                     &wide);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK || wide / 8u > len - start) {
				continue;
			}
			err = nesting_within(image, message + start, wide / 8u, child,
			                     depth + 1u);
			if (err != SITU_WALK_OK) {
				return err;
			}
			continue;
		}
		/* What the member hands its type (26.904): the child's offsets
		 * follow it, and one read under the parent's binding is no answer. */
		int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
		situ_walk_image bound;

		err = child_binding(image, message, len, shape, index, depth, child,
		                    handed, &bound);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK) {
			continue;
		}
		/* A `while` or delimited run names neither a count nor a size, and is
		 * no more one member for that: followed as one, the walk read the
		 * terminator as a nested struct and went on past it. */
		const uint8_t *rules = NULL;
		uint32_t       alts  = 0u;

		delimiter_span(image, index, &rules, &alts);
		const int ended = rules != NULL
		                  || one.repeat_code != SITU_WALK_NONE;
		if (!ended && one.array_count == SITU_WALK_NONE
		    && one.size_code == SITU_WALK_NONE) {
			err = nesting_within(&bound, message + start, len - start, child,
			                     depth + 1u);
			if (err != SITU_WALK_OK) {
				return err;
			}
			continue;
		}

		int64_t  count = -1;	/* negative: to the end of the frame */
		uint32_t at    = start;
		uint32_t end   = len;

		if (one.array_count != SITU_WALK_NONE) {
			count = one.array_count;
		} else if (ended) {
			count = one.repeat_code != SITU_WALK_NONE
			        ? (one.repeat_cap != 0u ? one.repeat_cap : 0xffff) : -1;
		} else {
			int64_t  value = 0;
			walk_ctx ctx   = {image, message, len, shape, depth};

			if (situ_walk_eval(image, one.size_code, ctx_load, &ctx,
			                   (int64_t)(len - start), &value)
			    != SITU_WALK_OK) {
				continue;
			}
			if (!size_code_is_bytes(image, one.size_code)) {
				count = value < 0 ? 0 : value;
			} else if (value >= 0 && value < (int64_t)(len - start)) {
				end = start + (uint32_t)value;
			}
		}
		const element_run run = elements_of(image, message, len, shape,
		                                    index, depth, child, handed);
		for (int64_t n = 0; (at < end || (end == len
		                                  && element_starts(&run, at)))
		     && (count < 0 || n < count); n++) {
			uint32_t extent = 0u;

			if (rules != NULL) {
				const uint32_t past = element_lead(image, child, message,
				                                   end, at);

				if (terminator_at(image, rules, alts, message, end,
				                  at + past)) {
					break;
				}
			}
			err = hand_element(&run, (uint32_t)n, &bound);
			if (err != SITU_WALK_OK) {
				return err;
			}
			err = nesting_within(&bound, message + at, end - at, child,
			                     depth + 1u);
			if (err != SITU_WALK_OK) {
				return err;
			}
			err = struct_extent(&bound, message + at, end - at, child,
			                    depth + 1u, &extent);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK || extent > end - at
			    || (extent == 0u && !passes_empty(&run, (uint32_t)n))) {
				break;
			}
			at += extent;
			if (one.repeat_code != SITU_WALK_NONE) {
				walk_ctx ctx  = {&bound, message + at - extent,
				                 end - at + extent, child, depth + 1u};
				int64_t  more = 0;

				err = situ_walk_eval(image, one.repeat_code, length_load, &ctx,
				                     (int64_t)(end - at), &more);
				if (err != SITU_WALK_OK || more == 0) {
					break;
				}
			}
		}
	}
	return SITU_WALK_OK;
}

/* Every element of a run of structs, through its own validator.
 *
 * The four backends' `_element_validation` and `report._run_elements`, one
 * walk per shape -- a count, `[remaining]`, `while` and a terminator --
 * each element at the extent the run's own walk gives it, so a record the
 * frame does not hold ends the walk as it ends the run (26.680). A refusal
 * is the element's own code and names the run (26.789). */
static situ_walk_err run_elements_validate(const situ_walk_image *image,
                                           const uint8_t *message,
                                           uint32_t len, uint32_t shape,
                                           uint32_t index, uint32_t depth,
                                           uint32_t from, uint32_t named,
                                           situ_walk_err *verdict,
                                           situ_walk_why *why)
{
	return run_elements_walk(image, message, len, shape, index, depth, from,
	                         named, verdict, why, NULL);
}

/* One element's part in a rule (26.1170): its body asked over its own
 * frame, or for `unique` its key's bytes compared with each kept before
 * it -- exact for a number as for a run of bytes, both sides of one width
 * and one encoding. */
/* An element's view, and the tally whose outer reads its body loads as
 * `arg_field 1, slot` (26.1487). */
typedef struct {
	walk_ctx          ctx;
	const rule_tally *tally;
} rule_ctx;

static situ_walk_err rule_load(void *raw, situ_walk_ask what, uint32_t index,
                               int32_t base, int64_t *out)
{
	rule_ctx *held = (rule_ctx *)raw;

	if (what == SITU_WALK_ASK_ARG_RESPONSE) {
		if (index >= held->tally->outers) {
			return SITU_WALK_MALFORMED;
		}
		*out = held->tally->outer[index];
		return SITU_WALK_OK;
	}
	if (what == SITU_WALK_ASK_ARG_PAST) {
		*out = index < held->tally->outers ? held->tally->past[index] : 0;
		return SITU_WALK_OK;
	}
	return ctx_load(&held->ctx, what, index, base, out);
}

/* One element's member, read by `body` over the element or, through `arm`,
 * over the arm -- where the variant chooses that arm, or `variant` is `arm`
 * and is a run of bytes that holds a struct (26.2009) -- as much of it as
 * the element has -- it is whole bytes inside the element and no shorter
 * than its struct, as each backend's accessor asks. `found` is 0
 * otherwise. */
static situ_walk_err element_member(const situ_walk_image *elements,
                                    const uint8_t *message, uint32_t at,
                                    uint32_t extent, uint32_t element,
                                    uint32_t depth, uint32_t body,
                                    uint32_t variant, uint32_t arm,
                                    int64_t *value, int *past,
                                    int *present)
{
	const uint8_t *base  = message + at;
	uint32_t       shape = element;
	uint32_t       len   = extent;

	*present = 0;
	if (arm != SITU_WALK_NONE) {
		uint32_t            chosen = SITU_WALK_NONE;
		uint32_t            off    = 0u;
		uint32_t            wide   = 0u;
		int                 refused = 0;
		situ_walk_placement held;

		const uint32_t      framed = variant == arm
		                             ? held_struct(elements, arm)
		                             : SITU_WALK_NONE;

		if ((framed == SITU_WALK_NONE
		     && (variant_arm(elements, base, extent, element, variant,
		                     depth + 1u, &chosen, &refused) != SITU_WALK_OK
		         || chosen != arm))
		    || situ_walk_offset_bits(elements, base, extent, element,
		                             arm, &off) != SITU_WALK_OK
		    || situ_walk_size_bits(elements, base, extent, element,
		                           arm, &wide) != SITU_WALK_OK) {
			return SITU_WALK_OK;
		}
		if (framed != SITU_WALK_NONE && off / 8u <= extent
		    && wide / 8u > extent - off / 8u) {
			wide = (extent - off / 8u) * 8u;
		}
		if (off % 8u != 0u || wide % 8u != 0u
		    || (uint64_t)off + wide > (uint64_t)extent * 8u
		    || situ_walk_placement_at(elements, arm, &held)
		       != SITU_WALK_OK) {
			return SITU_WALK_OK;
		}
		/* Nor is it there where the size its variant states is too small
		 * for it, or runs past the frame, as its accessor has it
		 * (26.2052). */
		if (framed == SITU_WALK_NONE) {
			situ_walk_placement stated;
			uint32_t            window = 0u;

			if (situ_walk_placement_at(elements, variant, &stated)
			    != SITU_WALK_OK) {
				return SITU_WALK_OK;
			}
			if (stated.size_code != SITU_WALK_NONE
			    && (situ_walk_size_bits(elements, base, extent, element,
			                            variant, &window) != SITU_WALK_OK
			        || wide > window
			        || (uint64_t)off + window
			           > (uint64_t)extent * 8u)) {
				return SITU_WALK_OK;
			}
		}
		shape = framed != SITU_WALK_NONE ? framed : held.type_struct;
		if (shape >= elements->struct_count) {
			return SITU_WALK_OK;
		}
		if (elements->struct_stride >= 20u) {
			const uint32_t floor = u32_at(elements->structs
			                              + shape
			                                * elements->struct_stride
			                              + 16u);

			if (floor != SITU_WALK_NONE && wide < floor) {
				return SITU_WALK_OK;
			}
		}
		base  = base + off / 8u;
		len   = wide / 8u;
	}
	{
		walk_ctx            ctx = {elements, base, len, shape, depth + 2u};
		const situ_walk_err err = read_whole(elements, body, &ctx, value,
		                                     past);
		if (err != SITU_WALK_OK) {
			return err;
		}
	}
	*present = 1;
	return SITU_WALK_OK;
}

/* Kind 5 (26.1488): element `key`'s member, and no other's. */
static situ_walk_err rule_position(const situ_walk_image *elements,
                                   const uint8_t *message, uint32_t at,
                                   uint32_t extent, uint32_t element,
                                   uint32_t depth, rule_tally *tally)
{
	if (tally->n != tally->key + 1u) {
		return SITU_WALK_OK;
	}
	return element_member(elements, message, at, extent, element, depth,
	                      tally->body, tally->variant, tally->arm,
	                      &tally->value, &tally->found_past, &tally->found);
}

static situ_walk_err rule_element(const situ_walk_image *elements,
                                  const situ_walk_image *image,
                                  const uint8_t *message, uint32_t len,
                                  uint32_t at, uint32_t extent,
                                  uint32_t element, uint32_t depth,
                                  rule_tally *tally)
{
	(void)image;
	tally->n += 1u;
	/* `at` (26.1484) asks the element whose position its key word holds,
	 * and no other; `n` is one past the element in hand. */
	if (tally->kind == 4u && tally->n != tally->key + 1u) {
		return SITU_WALK_OK;
	}
	if (tally->kind == 5u) {
		return rule_position(elements, message, at, extent, element, depth,
		                     tally);
	}
	if (tally->absent) {
		return SITU_WALK_OK;
	}
	if (tally->kind == 3u) {
		uint32_t off  = 0u;
		uint32_t size = 0u;
		situ_walk_err err = situ_walk_offset_bits(elements, message + at,
		                                          extent, element, tally->key,
		                                          &off);
		if (err == SITU_WALK_OK && delimiter_rules(elements, tally->key)
		                           != NULL) {
			/* A delimited key is its content, the terminator not part of
			 * it: a name ended by a space and the same name at the end
			 * are one name, as each backend compares them. */
			uint32_t content    = 0u;
			uint32_t took       = 0u;
			int      terminated = 0;

			err = situ_walk_scan(elements, message + at, extent, tally->key,
			                     off / 8u, &content, &terminated, &took);
			size = content * 8u;
		} else if (err == SITU_WALK_OK) {
			err = situ_walk_size_bits(elements, message + at, extent,
			                          element, tally->key, &size);
		}
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (tally->kept >= RULE_UNIQUE_MOST) {
			return SITU_WALK_UNSUPPORTED;
		}
		/* A key off a byte boundary -- a bit field -- is compared by its
		 * value, as each backend compares a scalar key; a byte-aligned one
		 * by its bytes, which a byte run needs and a scalar agrees with. */
		if (off % 8u != 0u || size % 8u != 0u) {
			walk_ctx ctx   = {elements, message + at, extent, element,
			                  depth + 1u};
			int64_t  value = 0;

			err = ctx_load(&ctx, SITU_WALK_ASK_VALUE, tally->key, 0, &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			for (uint32_t k = 0u; k < tally->kept; k++) {
				if (tally->key_len[k] == UINT32_MAX
				    && tally->key_value[k] == value) {
					tally->repeated = 1;
				}
			}
			tally->key_len[tally->kept]   = UINT32_MAX;
			tally->key_value[tally->kept] = value;
			tally->kept += 1u;
			return SITU_WALK_OK;
		}
		if (off / 8u + size / 8u > extent) {
			return SITU_WALK_UNSUPPORTED;
		}
		const uint32_t key_at  = at + off / 8u;
		const uint32_t key_len = size / 8u;
		for (uint32_t k = 0u; k < tally->kept && !tally->repeated; k++) {
			if (tally->key_len[k] != key_len) {
				continue;
			}
			uint32_t i = 0u;
			while (i < key_len
			       && message[tally->key_at[k] + i] == message[key_at + i]) {
				i++;
			}
			if (i == key_len) {
				tally->repeated = 1;
			}
		}
		tally->key_at[tally->kept]  = key_at;
		tally->key_len[tally->kept] = key_len;
		tally->kept += 1u;
		(void)len;
		return SITU_WALK_OK;
	}
	/* What the body reads through an arm of this element (26.1548): the
	 * value in its slot and in the next whether the arm is there. */
	for (uint32_t k = 0u; k + 1u < tally->outers; k++) {
		const uint8_t *read = tally->through[k];
		int            there = 0;

		if (read == NULL || u32_at(read + 12u) == RULE_ELEMENT_BEFORE
		    || u32_at(read + 16u) != 0u) {
			continue;
		}
		tally->outer[k] = 0;
		tally->past[k]  = 0;
		const situ_walk_err err = element_member(elements, message, at,
		                                         extent, element, depth,
		                                         u32_at(read + 8u),
		                                         u32_at(read + 20u),
		                                         u32_at(read + 24u),
		                                         &tally->outer[k],
		                                         &tally->past[k], &there);
		if (err != SITU_WALK_OK) {
			return err;
		}
		tally->outer[k + 1u] = there;
	}
	{
		walk_ctx inner = {elements, message + at, extent, element,
		                  depth + 1u};
		rule_ctx ctx   = {inner, tally};
		int64_t  value = 0;

		/* The first element has none before it to be asked beside. */
		if (!tally->pairs || tally->n > 1u) {
			const situ_walk_err err = situ_walk_eval(
			        elements, tally->body, rule_load, &ctx,
			        (int64_t)extent, &value);

			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		for (uint32_t k = 0u; tally->pairs && k < tally->outers; k++) {
			const uint8_t *read = tally->through[k];

			if (read != NULL
			    && u32_at(read + 12u) == RULE_ELEMENT_BEFORE) {
				const situ_walk_err err = read_whole(
				        elements, u32_at(read + 8u), &inner,
				        &tally->outer[k], &tally->past[k]);

				if (err != SITU_WALK_OK) {
					return err;
				}
			}
		}
		if (tally->kind == 9u) {
			/* The packer holds what one adds to 63 bits over every
			 * element a message has room for. */
			if (value < 0 || tally->total > INT64_MAX - value) {
				return SITU_WALK_UNSUPPORTED;
			}
			tally->total += value;
		} else if (tally->kind == 8u) {
			/* Each stage is asked of the elements behind the one that
			 * met the stage before. */
			if (tally->stage < tally->key
			    && (((uint64_t)value >> tally->stage) & 1u) != 0u) {
				tally->stage += 1u;
			}
		} else if (value != 0) {
			tally->hits += 1u;
		}
	}
	return SITU_WALK_OK;
}

/* The walk itself: each element validated, or -- given a `tally` -- asked
 * a rule's body instead (26.1170). A run the walk does not take is
 * UNSUPPORTED for a rule, where for validation it adds nothing. */
static situ_walk_err run_elements_walk(const situ_walk_image *image,
                                       const uint8_t *message,
                                       uint32_t len, uint32_t shape,
                                       uint32_t index, uint32_t depth,
                                       uint32_t from, uint32_t named,
                                       situ_walk_err *verdict,
                                       situ_walk_why *why,
                                       rule_tally *tally)
{
	situ_walk_placement held;
	situ_walk_err       err = situ_walk_placement_at(image, index, &held);
	const uint8_t      *rules = NULL;
	uint32_t            alts  = 0u;
	uint32_t            room  = 0u;

	if (err != SITU_WALK_OK) {
		return err;
	}
	delimiter_span(image, index, &rules, &alts);
	if (held.type_struct == SITU_WALK_NONE
	    || held.type_struct >= image->struct_count
	    || varint_rules(image, index) != NULL
	    || (held.repeat_code == SITU_WALK_NONE && rules == NULL
	        && held.size_code == SITU_WALK_NONE
	        && held.array_count == SITU_WALK_NONE)) {
		return tally != NULL ? SITU_WALK_UNSUPPORTED : SITU_WALK_OK;
	}
	if (tally == NULL && !element_validatable(image, held.type_struct)
	    && !argument_rows(image, index)) {
		return SITU_WALK_OK;
	}
	/* What the run hands each element (0068). */
	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image elements;
	err = child_binding(image, message, len, shape, index, depth,
	                    held.type_struct, handed, &elements);
	if (err != SITU_WALK_OK) {
		return err;
	}
	/* An arm is a member of its variant, not of this struct's chain: the
	 * arm's own path asks with the variant's start, `from` (26.790). */
	for (uint32_t i = 0u; from == SITU_WALK_NONE && i < image->arm_count;
	     i++) {
		if (u32_at(image->arms + (size_t)i * image->arm_stride + 4u)
		    == index) {
			return tally != NULL ? SITU_WALK_UNSUPPORTED : SITU_WALK_OK;
		}
	}
	/* `record_run_walk`'s guard, whose elements these are (26.930). */
	if (rules != NULL) {
		const int open_end = rules[17] == 0u
		                     || !must_be_terminated_at(image, index);

		room = (alts == 1u && (!open_end || rules[16] == 1u))
		       ? rules[16] : 1u;
	}

	uint32_t start = from;
	if (start == SITU_WALK_NONE) {
		err = offset_bits_deep(image, message, len, shape, index, depth,
		                       &start);
		if (err != SITU_WALK_OK) {
			return err == SITU_WALK_UNSUPPORTED ? err : SITU_WALK_OK;
		}
		if (start % 8u) {
			return SITU_WALK_UNSUPPORTED;
		}
		start /= 8u;
	}

	const uint8_t *inner = image->structs
	                       + held.type_struct * image->struct_stride;
	const uint32_t fixed = u32_at(inner + 8);
	const int      bytes = rules == NULL
	                       && held.repeat_code == SITU_WALK_NONE
	                       && held.size_code != SITU_WALK_NONE
	                       && size_code_is_bytes(image, held.size_code);
	int64_t        count = 0;
	uint32_t       cap   = 0xffffu;

	if (held.repeat_code != SITU_WALK_NONE) {
		cap = held.repeat_cap != 0u ? held.repeat_cap : 0xffffu;
	} else if (rules == NULL && !bytes) {
		if (held.array_count != SITU_WALK_NONE) {
			count = held.array_count;
		} else {
			walk_ctx ctx = {image, message, len, shape, depth};

			err = situ_walk_eval(image, held.size_code, length_load, &ctx,
			                     (int64_t)(len > start ? len - start : 0u),
			                     &count);
			if (err != SITU_WALK_OK) {
				return err;
			}
		}
		if (count < 0) {
			count = 0;
		}
	}

	uint32_t at = start;
	uint32_t n  = 0u;
	const element_run run = elements_of(image, message, len, shape, index,
	                                    depth, held.type_struct, handed);
	const uint32_t    end = at > len ? len : run_end(rules, at, len);

	while (element_starts(&run, at)) {
		uint32_t extent = 0u;

		if (held.repeat_code != SITU_WALK_NONE && n >= cap) {
			break;
		}
		if (rules != NULL) {
			if (room > end - at) {
				break;
			}
			const uint32_t past = element_lead(image, held.type_struct,
			                                   message, len, at);

			if (terminator_at(image, rules, alts, message, end, at + past)
			    != 0u) {
				at += past;
				break;
			}
		}
		if (rules == NULL && held.repeat_code == SITU_WALK_NONE && !bytes
		    && (int64_t)n >= count) {
			break;
		}
		err = hand_element(&run, n, &elements);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (fixed != SITU_WALK_NONE) {
			extent = fixed / 8u;
		} else {
			err = struct_extent(&elements, message + at, len - at,
			                    held.type_struct, depth + 1u, &extent);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				break;
			}
		}
		if (extent > end - at || (extent == 0u && !passes_empty(&run, n))) {
			break;
		}

		if (tally != NULL) {
			err = rule_element(&elements, image, message, len, at, extent,
			                   held.type_struct, depth, tally);
			if (err != SITU_WALK_OK) {
				return err;
			}
			goto advance;
		}

		situ_walk_err inner_verdict = SITU_WALK_OK;
		/* The row's fifth word, where the image carries it (26.577). */
		const uint32_t floor = image->struct_stride >= 20u
		                       ? u32_at(inner + 16) : SITU_WALK_NONE;

		/* The element's own minimum against the extent the walk gave it,
		 * which every backend's `check` asks first: a nested member's
		 * reason (26.577), met by an element. */
		if (floor != SITU_WALK_NONE && extent * 8u < floor) {
			record(why, named, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		err = validate_deep(&elements, message + at, extent,
		                    held.type_struct, depth + 1u, &inner_verdict,
		                    NULL);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (inner_verdict != SITU_WALK_OK) {
			record(why, named, SITU_WALK_NO_CHECK);
			*verdict = inner_verdict;
			return SITU_WALK_OK;
		}
	advance:
		at += extent;
		n  += 1u;

		if (held.repeat_code != SITU_WALK_NONE) {
			walk_ctx ctx  = {&elements, message + at - extent,
			                 len - at + extent, held.type_struct, depth + 1u};
			int64_t  more = 0;

			err = situ_walk_eval(image, held.repeat_code, length_load, &ctx,
			                     (int64_t)(len - at), &more);
			if (err != SITU_WALK_OK || more == 0) {
				break;
			}
		}
	}
	return SITU_WALK_OK;
}

/* Every element an `indexed` region's table points at, validated.
 *
 * `report._indexed_elements` line for line, and each backend's `_at`: an
 * entry read in the region's own terms, measured from the region, the
 * message or the member the row names, and the element measured there. One
 * the frame does not hold is BOUNDS, as an element of a counted run the
 * frame does not hold is (26.676, 26.792). */
static situ_walk_err indexed_elements_validate(const situ_walk_image *image,
                                               const uint8_t *message,
                                               uint32_t len, uint32_t shape,
                                               uint32_t index, uint32_t depth,
                                               const uint8_t *row,
                                               uint32_t table_bits,
                                               uint32_t count,
                                               situ_walk_err *verdict,
                                               situ_walk_why *why)
{
	situ_walk_placement held;
	situ_walk_err       err = situ_walk_placement_at(image, index, &held);
	const uint32_t      entry_bits = u32_at(row + 4);
	uint32_t            base = 0u;
	/* What the offsets reach over: this frame, or the whole message where
	 * they count from its start (26.1917). */
	const uint8_t      *from     = message;
	uint32_t            from_len = len;

	if (err != SITU_WALK_OK) {
		return err;
	}
	if (held.type_struct == SITU_WALK_NONE
	    || held.type_struct >= image->struct_count
	    || (!element_validatable(image, held.type_struct)
	        && !argument_rows(image, index))) {
		return SITU_WALK_OK;
	}
	/* What the region hands each element (0068). */
	int64_t         handed[SITU_WALK_ARGUMENTS_MAX];
	situ_walk_image elements;
	err = child_binding(image, message, len, shape, index, depth,
	                    held.type_struct, handed, &elements);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (row[12] == 0u) {
		base = table_bits / 8u;
	} else if (row[12] == 1u) {
		if (image->root != NULL) {
			from     = image->root;
			from_len = image->root_len;
		}
	} else {
		const uint32_t member = image->index_stride >= 20u
		                        ? u32_at(row + 16) : SITU_WALK_NONE;
		uint32_t       bits   = 0u;

		if (member == SITU_WALK_NONE
		    || offset_bits_deep(image, message, len, shape, member, depth,
		                        &bits) != SITU_WALK_OK) {
			return SITU_WALK_OK;
		}
		base = bits / 8u;
	}

	const uint8_t *inner = image->structs
	                       + held.type_struct * image->struct_stride;
	const uint32_t fixed = u32_at(inner + 8);
	const uint32_t floor = image->struct_stride >= 20u
	                       ? u32_at(inner + 16) : SITU_WALK_NONE;

	for (uint32_t i = 0u; i < count; i++) {
		uint64_t      value  = 0u;
		uint32_t      extent = 0u;
		uint32_t      start;
		situ_walk_err inner_verdict = SITU_WALK_OK;

		if (read_at(message, len, &held, table_bits + i * entry_bits,
		            entry_bits, &value) != SITU_WALK_OK) {
			return SITU_WALK_OK;	/* the table's own check said so */
		}
		/* At the end itself an element of no bytes is whole (26.1938). */
		if (value > from_len || base > from_len - (uint32_t)value) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		start = base + (uint32_t)value;
		if (fixed != SITU_WALK_NONE) {
			extent = fixed / 8u;
		} else {
			err = struct_extent(&elements, from + start, from_len - start,
			                    held.type_struct, depth + 1u, &extent);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}
		if (extent > from_len - start
		    || (floor != SITU_WALK_NONE && extent * 8u < floor)) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		err = validate_deep(&elements, from + start, extent, held.type_struct,
		                    depth + 1u, &inner_verdict, NULL);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (inner_verdict != SITU_WALK_OK) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = inner_verdict;
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_OK;
}

static situ_walk_err validate_frame(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t depth,
                                    situ_walk_err *verdict,
                                    situ_walk_why *why);

/* A struct validated with its members' sizes held for the whole of it
 * (26.1233). Each check asks its member's offset, an offset sums the sizes
 * in front of it, and the sum held them only while it ran -- so every
 * member measured all those before it again, nested structs and delimiter
 * scans included: 35 struct measurements per element of a JSON array of
 * numbers, 22 now. A fixed-size struct places every member by number and
 * has nothing to hold. */
static situ_walk_err validate_deep(const situ_walk_image *image,
                                   const uint8_t *message, uint32_t len,
                                   uint32_t shape, uint32_t depth,
                                   situ_walk_err *verdict,
                                   situ_walk_why *why)
{
	situ_walk_image bound;
	walk_sizes      sizes;
	uint32_t        count = 0u;

	if (shape >= image->struct_count) {
		return SITU_WALK_BOUNDS;
	}
	if (u32_at(image->structs + shape * image->struct_stride + 8)
	                != SITU_WALK_NONE) {
		return validate_frame(image, message, len, shape, depth, verdict,
		                      why);
	}
	bound = *image;
	sizes.message = message;
	sizes.len     = len;
	sizes.shape   = shape;
	sizes.first   = 0u;
	sizes.known   = 0u;
	if (situ_walk_members(image, shape, &sizes.first, &count) != SITU_WALK_OK) {
		sizes.message = NULL;
	}
	bound.sizes = &sizes;
	return validate_frame(&bound, message, len, shape, depth, verdict, why);
}

static situ_walk_err validate_frame(const situ_walk_image *image,
                                    const uint8_t *message, uint32_t len,
                                    uint32_t shape, uint32_t depth,
                                    situ_walk_err *verdict,
                                    situ_walk_why *why)
{
	if (shape >= image->struct_count) {
		return SITU_WALK_BOUNDS;
	}
	/* `>`, as `struct_extent` and `while_walk` ask it: `[limit = N]`
	 * counts edges, so N + 1 structs are inside it (26.288). That change
	 * left this one at `>=`, which nothing reached until a run's elements
	 * were validated and the deepest of nine was refused (26.791). */
	if (depth > depth_ceiling(image, shape)) {
		return SITU_WALK_UNSUPPORTED;
	}
	if (image->holds_count != 0u && has_depth(image, shape)) {
		situ_walk_err deep = nesting_within(image, message, len, shape, 0u);

		if (deep != SITU_WALK_OK) {
			return deep;
		}
	}

	/* The image says whether it carries every check for this struct. Where
	 * it does not, there is no partial answer to give: `validate` is one
	 * verdict about a whole struct, and a partial one reports OK for the
	 * rules it happened to be given. */
	const uint8_t *entry = image->structs + shape * image->struct_stride;
	if ((u32_at(entry + 12) & STRUCT_VALIDATABLE) == 0u) {
		return SITU_WALK_UNSUPPORTED;
	}

	/* The frame has to hold the struct's own minimum before anything in it
	 * is placed -- section 20.2's check, the one every constant-offset
	 * access below it depends on, and what the Python walk does when it
	 * acquires a view. Without it the two agreed about every well-formed
	 * message and disagreed about short ones, C answering for the members
	 * that happened to fit. */
	/* **And the MINIMUM where there is no fixed size**, which is the half
	 * this was missing. `size_bits` is `NONE` for a variable struct, so the
	 * check above skipped every one of them: `edges.keywords` is ten bytes
	 * of fixed members and then `u8 body[class + 1]`, so it needs eleven
	 * and an eight-byte frame was walked as well formed while the Python
	 * walk refused it on acquisition. C answered for the members that
	 * happened to fit -- which is word for word what the comment above
	 * says this check exists to stop, for the fixed case it did cover.
	 *
	 * The number has been in the image since 26.577 and was read by the
	 * Python walker alone; 26.837 gave the C walker it for a NESTED
	 * struct's minimum, and this is the same omission one level up, at the
	 * struct a walk starts from. Guarded on the stride for that entry's
	 * reason: the row grew the field then and an older image lacks it. */
	uint32_t floor = u32_at(entry + 8);
	if (floor == SITU_WALK_NONE && image->struct_stride >= 20u) {
		floor = u32_at(entry + 16);
	}
	if (floor != SITU_WALK_NONE && len < (floor + 7u) / 8u) {
		record(why, SITU_WALK_NONE, SITU_WALK_NO_CHECK);
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}

	uint32_t first = 0u;
	uint32_t count = 0u;
	situ_walk_err err = situ_walk_members(image, shape, &first, &count);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* The mirror of that floor, and only where a cap was DECLARED: a
	 * `[remaining] max N` run takes the whole remainder, so a frame past the
	 * struct's maximum holds a run past its cap (0059). The image carries
	 * this ceiling only for a struct with such a run, the condition each
	 * backend's `SIZE_MAX` check has; an image packed before the row grew
	 * it has none, and the run's own cap below still refuses.
	 *
	 * The STRUCT's ceiling, not the run's. This asked each capped run's own
	 * reach here, ahead of the members, so behind a variable member -- bbq's
	 * bodies -- a frame within the struct's maximum was BOUNDS for the run
	 * where all four backends, asking the run in its place, found a count
	 * past its `[max]` first and said CONSTRAINT (26.1681). */
	if (image->struct_stride >= 24u) {
		const uint32_t ceiling = u32_at(entry + 20);

		if (ceiling != SITU_WALK_NONE && len > ceiling) {
			record(why, SITU_WALK_NONE, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
	}

	for (uint32_t i = 0u; i < count; i++) {
		const uint32_t index = first + i;
		situ_walk_placement held;

		err = situ_walk_placement_at(image, index, &held);
		if (err != SITU_WALK_OK) {
			return err;
		}

		uint32_t rows = 0u;
		const uint8_t *checks = check_rows(image, index, &rows);

		/* A kind of check this build does not render makes the whole
		 * struct unanswerable rather than the member unchecked. Skipping
		 * one would answer OK for a message that breaks it, which is the
		 * one wrong answer indistinguishable from a right one. */
		for (uint32_t c = 0u; c < rows; c++) {
			const uint8_t kind = checks[c * image->constraint_stride + 12];
			if (kind != CHECK_MUST_EQ && kind != CHECK_MINIMUM
			                && kind != CHECK_MAXIMUM
			                && kind != CHECK_MUST_EQ_BY
			                && kind != CHECK_MINIMUM_BY
			                && kind != CHECK_MAXIMUM_BY
			                && kind != CHECK_MUST_BE_ZERO
			                && kind != CHECK_MUST_BE_ONE
			                && kind != CHECK_ENUM_KNOWN
			                && kind != CHECK_FITS_FRAME
			                && kind != CHECK_ARM_SELECTED
			                && kind != CHECK_DIGITS_VALID
			                && kind != CHECK_DIGITS_MINIMAL
			                && kind != CHECK_TERMINATED
			                && kind != CHECK_NUL_TERMINATED
			                && kind != CHECK_ENCODED_AS
			                && kind != CHECK_ZERO_RUN
			                && kind != CHECK_PINNED_RUN
			                && kind != CHECK_ENCODED_FROM
			                && kind != CHECK_ENCODING_ARM
			                && kind != CHECK_PAD_LENGTH_MIN
			                && kind != CHECK_PAD_LENGTH_MAX
			                && kind != CHECK_ENUM_EACH
			                && kind != CHECK_MATCHES
			                && kind != CHECK_ELEMENTS_MAX
			                && kind != CHECK_IS_FLOAT
			                && (kind < CHECK_CHARS
			                    || kind > CHECK_CHARS_LAST)) {
				return SITU_WALK_UNSUPPORTED;
			}
		}

		/* A `[since]` member is there only in a message whose own version
		 * reaches it. `[since]` is append-only, so a member the version
		 * excludes shifts nothing after it and is simply not placed or
		 * checked -- reading it would answer for bytes the message never
		 * claimed to carry. The version field is named per shape in the
		 * versions table; read it, and skip the member where the message's
		 * version is below the member's `since`. */
		const uint8_t *prow = image->placements
		                      + index * image->placement_stride;
		const uint16_t since = u16_at(prow + 44u);
		if (since != 0u) {
			uint32_t carries = SITU_WALK_NONE;
			for (uint32_t v = 0u; v < image->version_count; v++) {
				const uint8_t *row = image->versions
				                     + v * image->version_stride;
				if (u32_at(row) == shape) {
					carries = u32_at(row + 4);
					break;
				}
			}
			/* A `[since]` member in a shape the image gives no version
			 * field is one this build cannot answer rather than answer
			 * wrongly -- the Python walk treats a missing version the same
			 * way. */
			if (carries == SITU_WALK_NONE) {
				return SITU_WALK_UNSUPPORTED;
			}
			uint64_t version = 0u;
			err = situ_walk_read(image, message, len, shape, carries,
			                     &version);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				/* The frame does not reach the version field: BOUNDS, as
				 * the Python walk answers when the read is refused. */
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			if (version < since) {
				continue;	/* this version does not carry the member */
			}
		}

		/* One nested member, not a run of them and not a variant: a run gets
		 * the repeated check rather than the nested one, and recursing into
		 * it would validate element zero as though it were the member.
		 *
		 * A DELIMITED one is a run too, and this did not say so.
		 * `T x[] until "D"` is a run of records that ENDS at a terminator,
		 * not a member that ends at a delimiter -- 8.6.3's distinction, and
		 * `report._validate` has carried the exclusion all along. Without
		 * it this descended into `edges.kv_block`'s `entries` as though the
		 * whole run were one `kv`, validated element zero's members against
		 * the run's bytes, and answered CONSTRAINT where the four backends
		 * and the Python walk all answer OK (26.349).
		 *
		 * Found by asking the two walkers about the CORPUS rather than
		 * about six schemas written for the question. */
		uint32_t on_arms = 0u;
		/* Nor an `indexed` region, whose `type_struct` is its ELEMENT's:
		 * the elements are validated where the table points them
		 * (`indexed_elements_validate`), and descending here validated one
		 * element over the bytes after the table -- so a sqlite page of
		 * zero cells in eight or nine bytes, nothing after its header, was
		 * BOUNDS here and valid to the four backends and the Python walk
		 * (26.1143). */
		const int nested = (held.type_struct != SITU_WALK_NONE
		                    && held.repeat_code == SITU_WALK_NONE
		                    && held.array_count == SITU_WALK_NONE
		                    && held.size_code == SITU_WALK_NONE
		                    && delimiter_rules(image, index) == NULL
		                    && arm_rows(image, index, &on_arms) == NULL
		                    && table_row(image->indexes, image->index_count,
		                                 image->index_stride, index) == NULL);

		/* A STRUCT PLACED BY `at`, validated where the message puts it:
		 * from the root, not from this struct's own bytes, and bounded by
		 * the message rather than this frame -- a located member reaches
		 * past the frame by construction (9.8, 26.446). `report.py` asks
		 * the same of `frame_end` (26.1043). */
		if (nested && held.located_code != SITU_WALK_NONE
		    && image->root != NULL) {
			situ_walk_err   inner = SITU_WALK_OK;
			int64_t         values[SITU_WALK_ARGUMENTS_MAX];
			situ_walk_image bound;
			walk_ctx        ctx   = {image, message, len, shape, depth};
			int64_t         where = 0;
			uint32_t        span  = 0u;

			err = situ_walk_eval(image, held.located_code, ctx_load, &ctx,
			                     (int64_t)len, &where);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK || where < 0
			    || (uint64_t)where > image->root_len) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			err = child_binding(image, message, len, shape, index, depth,
			                    held.type_struct, values, &bound);
			if (err != SITU_WALK_OK) {
				return err;
			}
			err = struct_extent(&bound, image->root + where,
			                    image->root_len - (uint32_t)where,
			                    held.type_struct, depth + 1u, &span);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK
			    || span > image->root_len - (uint32_t)where) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			err = validate_deep(&bound, image->root + where, span,
			                    held.type_struct, depth + 1u, &inner, why);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (inner != SITU_WALK_OK) {
				*verdict = inner;
				return SITU_WALK_OK;
			}
			continue;
		}

		/* Behind a varint the codec wrote, nothing is placed: its width is
		 * in the plaintext (26.1737). The Python walk's `Unplaceable`
		 * stops its member walk there and answers for what came before,
		 * as the four decline everything past the region (26.570). */
		if (behind_codec_output(image, first, index)) {
			break;
		}

		/* Every member is *placed*, not only the constrained ones: a struct
		 * whose later members the frame does not reach is BOUNDS before any
		 * constraint is asked. */
		uint32_t at   = 0u;
		uint32_t wide = 0u;
		err = situ_walk_offset_bits(image, message, len, shape, index, &at);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		if (err != SITU_WALK_OK) {
			/* A run placed by `at` is where the message says, past this
			 * frame or before it: `report._validate` has it (26.1591). */
			if (held.located_code != SITU_WALK_NONE
			    && held.type_struct == SITU_WALK_NONE
			    && !placed_to_be_read(image, index, &held)) {
				continue;
			}
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		err = situ_walk_size_bits(image, message, len, shape, index, &wide);
		if (err == SITU_WALK_UNSUPPORTED) {
			return err;
		}
		/* A located member past 2^29 bytes has a width no `uint32_t` of bits
		 * holds, and that is this walker's arithmetic and not the message:
		 * such a member reaches past the frame by construction (9.8), so
		 * bmp's `image_size` of 0xff000018 is a clamp in every other reader. */
		if (err != SITU_WALK_OK) {
			/* ...but a located STRUCT is validated where the message puts
			 * it, as every backend does (26.967), so one the message does
			 * not hold is BOUNDS: its own lengths sit past the end, which
			 * is the failure here, and `walk.py` refuses it. A run of
			 * bytes keeps the clamp the comment above describes. */
			if (held.located_code != SITU_WALK_NONE
			    && (held.type_struct != SITU_WALK_NONE
			        || placed_to_be_read(image, index, &held))) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			if (held.located_code != SITU_WALK_NONE) {
				continue;
			}
			/* Nor an `indexed` region: its elements are where the table
			 * points them and are validated there, and its own reach is
			 * no member's length -- `walk.py` measures it and asks only
			 * that the TABLE fit, below. A sqlite leaf page of no cells
			 * whose bytes after the header read as one oversized cell was
			 * BOUNDS here and valid to the readers (26.1162, found by
			 * `make fuzz-walker-c-differ`). */
			if (table_row(image->indexes, image->index_count,
			              image->index_stride, index) == NULL) {
				/* Too wide to count in bits is past any frame, and where
				 * the member is held to the frame that is the check that
				 * refuses it, as `report` names it with integers that do
				 * not overflow: riff's `data[size]` under a drawn `size`
				 * (26.928). */
				uint32_t       check_total   = 0u;
				const uint8_t *check_table = check_rows(image, index, &check_total);
				uint8_t        named  = SITU_WALK_NO_CHECK;

				for (uint32_t c = 0u; check_table != NULL && c < check_total; c++) {
					if (check_table[c * image->constraint_stride + 12]
					                == CHECK_FITS_FRAME) {
						named = CHECK_FITS_FRAME;
					}
				}
				/* And a run the message counts, whose every element is held
				 * to the frame whatever its rows say -- `fits_frame` below a
				 * count of 2^29 elements, and so above it: gitidx's `names`
				 * under a count of 0x08000000 named no check here and
				 * `fits_frame` in `report.py` (26.1740). */
				if (held.size_code != SITU_WALK_NONE
				    && (held.type_struct != SITU_WALK_NONE
				        || varint_rules(image, index) != NULL)) {
					named = CHECK_FITS_FRAME;
				}
				record(why, index, named);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			wide = 0u;
		}
		/* A varint the frame cuts short. Its width is zero so that the lax
		 * reader goes on placing what follows, which is that reader's answer
		 * and not this one's (26.919). */
		if (varint_rules(image, index) != NULL
		    && held.array_count == SITU_WALK_NONE
		    && held.size_code == SITU_WALK_NONE) {
			uint32_t used  = 0u;
			uint64_t value = 0u;

			if (situ_walk_varint(image, message, len, index, at / 8u, &used,
			                     &value) == SITU_WALK_BOUNDS) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}
		/* A `[remaining] max N` run's own cap, in its place: behind a
		 * variable member the struct's ceiling above is looser than the
		 * run's, and a member before it that breaks a rule is the answer
		 * first, as in every backend (26.681, 26.1681). Summed in 64 bits:
		 * a cap near 2^32 bits must not wrap to a small reach (26.558). */
		if ((held.text_flags & SITU_WALK_FRAME_CAP) != 0u
		    && held.size_max_bits != SITU_WALK_NONE
		    && (uint64_t)len > ((uint64_t)at + held.size_max_bits + 7u) / 8u) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		{
			int past = 0;

			err = past_max(image, message, len, shape, index, depth, &held,
			               at / 8u, &past);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (past) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}
		/* The frame has to reach the member -- where its offset is dynamic,
		 * which is `report._validate`'s rule (`fixed and not offset_known`)
		 * and the generated backends', AND where it is a `[since]` member the
		 * version admits. A static offset is otherwise within the struct's
		 * own minimum, already checked on entry; a versioned one lies past
		 * it, and a message whose version claims the field and whose frame
		 * stops short of it is BOUNDS. All six readers left that unchecked
		 * until 26.746 -- this comment said so, as the reason not to be the
		 * one out of six -- while every backend's accessor refused the field.
		 * And NOT a located member, which satisfies both flags -- `at off`
		 * is a dynamic offset and is usually fixed-size -- while "a
		 * `located` member reaches past the frame by construction (9.8)".
		 * Its accessor asks the message on every call. Asking it here
		 * refused frames all four backends accept (26.446). */
		/* The member's own width, not its span: `at` is past its lead and
		 * `wide` counts the lead again, so the two overran by the lead --
		 * invisible while a frame had bytes after the member, and exposed
		 * when an element's view ends exactly at it, sexpr's `kind` after
		 * whitespace (26.791). The backends ask `in_bounds(offset, size)`. */
		uint32_t arms = 0u;

		/* Nor a variant whose arm the message's version predates: it is
		 * no bytes, however equal its arms are (26.1790). Nor a
		 * parameter, which is no bytes wherever it is written: behind a
		 * variable member at the frame's end it was refused (26.1858). */
		if (((held.flags & SITU_WALK_OFFSET_KNOWN) == 0u || since != 0u)
		                && (held.flags & SITU_WALK_SIZE_FIXED) != 0u
		                && (wide != 0u
		                    || arm_rows(image, index, &arms) == NULL)
		                && held.located_code == SITU_WALK_NONE
		                && (held.text_flags & SITU_WALK_PARAMETER) == 0u
		                && (at / 8u > len
		                    || (held.size_bits + 7u) / 8u > len - at / 8u)) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}

		/* An `indexed` region's offset table is `count` entries of
		 * `entry_bits` and has to fit the frame. That is the one check
		 * every backend makes about such a table, and it spells it:
		 *
		 *     if (situ_remaining_u32(view.limit, 8u) < count * 2u)
		 *             return SITU_ERR_BOUNDS;
		 *
		 * Neither walker could ask it -- the image wrote an INDEXES section
		 * that nothing loaded, and wrote `none` into its count bytecode --
		 * so the packer marked any struct holding one unvalidatable. A
		 * sqlite page declaring 2644 cells in a 46-byte frame was refused
		 * by all four backends and clean here.
		 *
		 * `SITU_WALK_NONE` in either field is still UNSUPPORTED rather than
		 * a pass: a table whose entry width or whose size nothing states is
		 * one nobody can bounds-check, and saying nothing is what the
		 * deferral was for. */
		{
			const uint8_t *row = table_row(image->indexes,
			                               image->index_count,
			                               image->index_stride, index);
			if (row != NULL) {
				const uint32_t entry_bits  = u32_at(row + 4);
				const uint32_t count_code  = u32_at(row + 8);

				if (entry_bits == SITU_WALK_NONE
				                || count_code == SITU_WALK_NONE) {
					return SITU_WALK_UNSUPPORTED;
				}

				const uint32_t here = at / 8u;
				const uint32_t room = here < len ? len - here : 0u;
				walk_ctx ctx = {image, message, len, shape, depth};
				int64_t  how_many = 0;

				err = situ_walk_eval(image, count_code, length_load, &ctx,
				                     (int64_t)room, &how_many);
				if (err != SITU_WALK_OK) {
					return err;
				}
				/* The sign first, so the multiply below is over a
				 * count and not over whatever a negative one wraps
				 * to. A count cannot be negative and the expression
				 * is signed, which is the same guard `report`'s
				 * `count < 0` makes on the other side. */
				if (how_many < 0) {
					record(why, index, SITU_WALK_NO_CHECK);
					*verdict = SITU_WALK_BOUNDS;
					return SITU_WALK_OK;
				}
				/* 64-bit, because a u32 count times a u32 entry
				 * width is what overflows -- and an overflow here
				 * would say a table fits that does not. */
				if ((uint64_t)how_many * (entry_bits / 8u)
				                > (uint64_t)room) {
					record(why, index, SITU_WALK_NO_CHECK);
					*verdict = SITU_WALK_BOUNDS;
					return SITU_WALK_OK;
				}

				/* And every element the table points at (26.792). */
				{
					situ_walk_err element = SITU_WALK_OK;

					err = indexed_elements_validate(image, message, len,
					                                shape, index, depth,
					                                row, at,
					                                (uint32_t)how_many,
					                                &element, why);
					if (err != SITU_WALK_OK) {
						return err;
					}
					if (element != SITU_WALK_OK) {
						*verdict = element;
						return SITU_WALK_OK;
					}
				}
			}
		}

		/* A run of bytes holding a struct frames it with exactly those
		 * bytes, so the inner `len` is the run's and nothing past it
		 * (26.898). */
		for (uint32_t h = 0u; h < image->holds_count; h++) {
			const uint8_t *row   = image->holds + h * image->holds_stride;
			situ_walk_err  inner = SITU_WALK_OK;

			if (u32_at(row) != index) {
				continue;
			}
			if (at / 8u > len || wide / 8u > len - at / 8u) {
				record(why, index, CHECK_FITS_FRAME);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			const uint32_t   child = u32_at(row + 4);
			const uint8_t   *shape_row = image->structs
			                             + child * image->struct_stride;
			if (image->struct_stride >= 20u
			                && u32_at(shape_row + 16) != SITU_WALK_NONE
			                && wide < u32_at(shape_row + 16)) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			err = validate_deep(image, message + at / 8u, wide / 8u, child,
			                    depth + 1u, &inner, why);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (inner != SITU_WALK_OK) {
				*verdict = inner;
				return SITU_WALK_OK;
			}
		}

		/* A run of an enum: every element one of its members, read in the
		 * run's own byte order as the backends' indexed getters read it
		 * (26.1013). After the run's own checks, so the elements are in
		 * the frame. */
		for (uint32_t c = 0u; c < rows; c++) {
			const uint8_t *row  = checks + c * image->constraint_stride;
			const uint32_t step = held.element_bits / 8u;
			const uint32_t first_byte = at / 8u;

			if (row[12] == CHECK_ENUM_EACH && held.element_bits % 8u != 0u) {
				/* Read by its bits, having no bytes of its own
				 * (26.1837), and only where the frame holds them all:
				 * a value amiss before its edge is not the news. */
				uint32_t many = 0u;

				if (first_byte > len
				    || ((uint64_t)at + wide + 7u) / 8u > len) {
					continue;
				}
				err = situ_walk_count(image, message, len, shape, index,
				                      &many);
				for (uint32_t one = 0u; err == SITU_WALK_OK && one < many;
				     one++) {
					uint64_t value = 0u;

					err = read_at(message, len, &held,
					              at + one * held.element_bits,
					              held.element_bits, &value);
					if (err == SITU_WALK_OK
					    && !enum_admits(image, (uint32_t)i64_at(row + 4),
					                    (int64_t)value)) {
						record(why, index, CHECK_ENUM_EACH);
						*verdict = SITU_WALK_CONSTRAINT;
						return SITU_WALK_OK;
					}
				}
				if (err != SITU_WALK_OK) {
					return err;
				}
				continue;
			}
			if (row[12] != CHECK_ENUM_EACH || step == 0u || step > 8u) {
				continue;
			}
			const uint32_t element_count = (wide / 8u) / step;

			if (first_byte > len || element_count > (len - first_byte) / step) {
				continue;
			}
			if (!enum_each(image, &held, message + first_byte, element_count,
			               (uint32_t)i64_at(row + 4))) {
				record(why, index, CHECK_ENUM_EACH);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}

		/* A nested member is `validate` called through, and its verdict is
		 * returned as it stands rather than folded into CONSTRAINT: the
		 * inner code is what the generated C propagates. Without this the
		 * enclosing struct validated nothing at all -- a header whose own
		 * version field was wrong parsed clean. */
		if (nested) {
			situ_walk_err    inner = SITU_WALK_OK;
			int64_t          values[SITU_WALK_ARGUMENTS_MAX];
			situ_walk_image  bound;
			err = child_binding(image, message, len, shape, index, depth,
			                    held.type_struct, values, &bound);
			if (err != SITU_WALK_OK) {
				return err;
			}
			/* Cut short by the frame: BOUNDS before anything inside is
			 * asked, as every backend's `situ_view_sub(view, base,
			 * extent, out)` refuses it (26.800). */
			if (at / 8u > len || (wide + 7u) / 8u > len - at / 8u) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			/* And the nested struct's own MINIMUM against the extent it
			 * measures, which is the check every backend's accessor makes
			 * and `report._validate` has made since 26.577 -- this walker
			 * never did. `edges.blocked_arg.one` is a
			 * `negotiated(block = block)` measuring 32 bits where its
			 * minimum is 40, and the Python accessor says so in as many
			 * words: "negotiated needs at least 5 bytes; 4 given". Without
			 * this, the walk descended into a truncated struct and
			 * answered VERSION from the variant inside it -- a verdict
			 * about the message's content for a message that is simply
			 * short, where five readers answered BOUNDS (26.837).
			 *
			 * Guarded on the stride because the row grew the field at
			 * 26.577 and an older image does not carry it. */
			if (image->struct_stride >= 20u
			                && table_row(image->indexes,
			                             image->index_count,
			                             image->index_stride, index) == NULL) {
				const uint8_t *row = image->structs
				                     + held.type_struct
				                       * image->struct_stride;
				const uint32_t row_floor = u32_at(row + 16);

				/* **Not an indexed region.** `type_struct` there is the
				 * ELEMENT's type and `wide` is the whole region's extent,
				 * so comparing them asks whether the region is at least
				 * one element long -- which is false for an empty table
				 * and says nothing about validity. A 16-byte frame
				 * declaring 0 cells was refused as BOUNDS where every
				 * other reader passes it. */
				if (row_floor != SITU_WALK_NONE && wide < row_floor) {
					record(why, index, SITU_WALK_NO_CHECK);
					*verdict = SITU_WALK_BOUNDS;
					return SITU_WALK_OK;
				}
			}
			/* Over the member's own extent, as every backend's
			 * `situ_view_sub(view, base, extent, out)` and `report`
			 * hand it: the rest of the frame let a json value with no
			 * bytes of its own read the `}` after it and answer
			 * CONSTRAINT where the six said BOUNDS. Its minimum hid that
			 * until a `before` terminator stopped counting (26.930). */
			/* Over the member's own extent, as every backend's
			 * `situ_view_sub(view, base, extent, out)` and `report`
			 * hand it: the rest of the frame let a json value with no
			 * bytes of its own read the `}` after it and answer
			 * CONSTRAINT where the six said BOUNDS. Its minimum hid that
			 * until a `before` terminator stopped counting (26.930).
			 * Not an indexed region, whose `wide` is the region's and
			 * whose `type_struct` is its element's. */
			err = validate_deep(&bound, message + at / 8u,
			                    table_row(image->indexes, image->index_count,
			                              image->index_stride, index) == NULL
			                    ? (wide + 7u) / 8u : len - at / 8u,
			                    held.type_struct, depth + 1u, &inner, why);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (inner != SITU_WALK_OK) {
				/* The inner walk recorded its own identity through the
				 * same `why`; overwriting it here would name the member
				 * that CONTAINS the refusal rather than the one that
				 * made it, which is not what `report.failed_check`
				 * answers -- it takes the last recorded, innermost. */
				*verdict = inner;
				return SITU_WALK_OK;
			}
			continue;
		}

		/* A delimited member's delimiter has to be there. A frame that does
		 * not contain it was cut short: the member ran to the end of the
		 * buffer rather than to its own end. */
		for (uint32_t c = 0u; c < rows; c++) {
			if (checks[c * image->constraint_stride + 12] != CHECK_TERMINATED) {
				continue;
			}
			uint32_t content    = 0u;
			uint32_t took       = 0u;
			int      terminated = 0;
			if (held.repeat_code != SITU_WALK_NONE) {
				/* A `while` run: the last element read says (26.927). */
				uint32_t run_count = 0u;
				err = while_walk(image, message, len, shape, index, depth,
				                 &run_count, &content, &terminated);
				/* A row of 1 is `| end`: reaching the frame's end ended
				 * the run as well; stopping short of it at an element the
				 * walk cannot read did not. */
				if (err == SITU_WALK_OK && !terminated
				                && i64_at(&checks[c * image->constraint_stride
				                                  + 4u]) == 1
				                && at / 8u + content >= len) {
					terminated = 1;
				}
			} else if (held.type_struct != SITU_WALK_NONE) {
				/* A run: the walk says, and not the last bytes, as an
				 * element may end in the terminator's byte (26.926). */
				uint32_t run_count = 0u;
				err = record_run_walk(image, message, len, shape, index,
				                      depth, &run_count, &content, &took);
				terminated = took != 0u;
			} else {
				err = situ_walk_scan(image, message, len, index, at / 8u,
				                     &content, &terminated, &took);
			}
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			/* Said only of one that is missing: written first and left
			 * there on the way past, it refused a whole message where
			 * nothing after it wrote the verdict again -- a number that
			 * ends at a delimiter and the variant it selects (26.1404). */
			if (err == SITU_WALK_OK && terminated) {
				continue;
			}
			record(why, index, CHECK_TERMINATED);
			*verdict = (err != SITU_WALK_OK) ? SITU_WALK_BOUNDS
			                                 : SITU_WALK_CONSTRAINT;
			return SITU_WALK_OK;
		}

		/* Whether the discriminant names an arm, and whether that arm
		 * validates. In the Python walk's order, which is the answer and
		 * not just the verdict: after the terminator and before the text
		 * number, because a member can be both and the first failure is
		 * what a reader is told. */
		for (uint32_t c = 0u; c < rows; c++) {
			const uint8_t *row = checks + c * image->constraint_stride;

			/* The size a variant states, in a row before its arms': too
			 * long for the frame is short, whatever arm it names
			 * (26.1591). */
			if (row[12] == CHECK_FITS_FRAME
			    && arm_rows(image, index, &on_arms) != NULL
			    && (at / 8u > len || (wide + 7u) / 8u > len - at / 8u)) {
				record(why, index, CHECK_FITS_FRAME);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			if (row[12] != CHECK_ARM_SELECTED) {
				continue;
			}
			err = arm_selects(image, message, len, shape, index, depth,
			                  i64_at(row + 4) != 0, verdict, why);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (*verdict != SITU_WALK_OK) {
				return SITU_WALK_OK;
			}
		}

		/* `pad_random(min, max)`: the pad's length against its bounds
		 * (0045), before the byte-run checks -- a pad of the wrong length
		 * is wrong whatever its bytes are.
		 *
		 * Measured as what is left of the frame from where the pad starts,
		 * which is what the four backends emit. NOT from `size_bits`: a
		 * `[remaining]` run carries no size program, so that answers the
		 * static MINIMUM, and for this member the minimum is one of the
		 * bounds being checked -- comparing a bound against itself accepts
		 * every pad of every length, which is what the Python walk did
		 * until it was measured against the backend. */
		for (uint32_t c = 0u; c < rows; c++) {
			const uint8_t *row  = checks + c * image->constraint_stride;
			const uint8_t  kind = row[12];
			const int64_t  want = i64_at(row + 4);
			uint32_t       length;

			if (kind != CHECK_PAD_LENGTH_MIN && kind != CHECK_PAD_LENGTH_MAX) {
				continue;
			}
			length = (at / 8u < len) ? len - at / 8u : 0u;
			if ((kind == CHECK_PAD_LENGTH_MIN && (int64_t)length < want)
			                || (kind == CHECK_PAD_LENGTH_MAX
			                    && (int64_t)length > want)) {
				record(why, index, kind);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}

		/* DOES THE FRAME HOLD THE RUN -- asked before anything reads the
		 * run's bytes, which is `report._validate`'s order and was not this
		 * walk's. The accessor clamps; this is where a message declaring
		 * more than it carries is called malformed, and it answers BOUNDS
		 * rather than CONSTRAINT.
		 *
		 * It sat in the value loop BELOW the span block, so a run carrying
		 * an encoding had its bytes read first, the read found the frame
		 * short, and the refusal was recorded with no check behind it. The
		 * two walkers then agreed on BOUNDS and disagreed about which check
		 * said so -- the exact silence 0051's comparison exists to break,
		 * and the encoding row was the whole discriminator: a plain
		 * `u8 body[n]` and a `[nul_terminated]` one both reached this check
		 * and agreed, because with no span row the block below is skipped.
		 * Found by `edges.sized_text` on the run it was added in (26.447). */
		for (uint32_t c = 0u; c < rows; c++) {
			if (checks[c * image->constraint_stride + 12] != CHECK_FITS_FRAME) {
				continue;
			}
			{
				uint32_t held_bits = 0u;
				/* The content, for the reason the check above gives. */
				err = content_bits_deep(image, message, len, shape, index,
				                        depth, &held_bits);
				if (err != SITU_WALK_OK) {
					return err;
				}
				if ((held_bits + 7u) / 8u > len - at / 8u) {
					record(why, index, CHECK_FITS_FRAME);
					*verdict = SITU_WALK_BOUNDS;
					return SITU_WALK_OK;
				}
			}
			break;
		}

		/* And within its `[size = N]`, which the reads are clamped to, so
		 * that only a check sees a declared length past it (26.1380). */
		err = within_pin(image, message, len, shape, index, depth, &held);
		if (err == SITU_WALK_BOUNDS) {
			record(why, index, CHECK_FITS_FRAME);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		if (err != SITU_WALK_OK) {
			return err;
		}

		/* And a region's extent, which is its codec's and declared by no
		 * member: `report._validate` asks the same (26.1384). */
		if (held.kind == KIND_REGION && delimiter_rules(image, index) == NULL) {
			uint32_t region_bits = 0u;

			err = size_bits_deep(image, message, len, shape, index, depth,
			                     &region_bits);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if ((region_bits + 7u) / 8u > len - at / 8u) {
				record(why, index, CHECK_FITS_FRAME);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}

		/* And a TEXT NUMBER the message counts, for any way of counting:
		 * past the frame its digits are absent, which is a run that does
		 * not fit rather than a parse to fail. The packer writes no
		 * `CHECK_FITS_FRAME` row for one, the text-number rows being its
		 * own, and `report._validate` asks it from the placement; this
		 * walk read the digits and named the spelling or the read, so
		 * `u8 n; decimal u32 count[n]` with `n` past the frame was
		 * `digits_minimal` here and `fits_frame` there (26.1078). */
		if (held.radix != 0u && held.radix_digits == 0u
		                && delimiter_rules(image, index) == NULL) {
			uint32_t held_bits = 0u;

			err = content_bits_deep(image, message, len, shape, index,
			                        depth, &held_bits);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if ((held_bits + 7u) / 8u > len - at / 8u) {
				record(why, index, CHECK_FITS_FRAME);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}

		/* AND EVERY ELEMENT A COUNTED RUN DECLARES, which no span check
		 * can see: a span is how far the run reached, and a walk that gave
		 * up early reaches less -- so nine bytes whose one element
		 * declared 203 compared 8 against 0 and validated clean (26.676).
		 *
		 * Outside the `CHECK_FITS_FRAME` loop above, and that is the
		 * point: `segments` carries no such constraint, so asking there
		 * left this walker answering OK where every backend refused.
		 * Which runs carry that check is the packer's to say and is a
		 * different question from which runs are counted runs of
		 * variable-size elements; `counted_run_fits` decides the second
		 * for itself and answers yes for everything else. */
		{
			int fits = 1;

			err = counted_run_fits(image, message, len, shape, index,
			                       depth, &fits);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (!fits) {
				record(why, index, CHECK_FITS_FRAME);
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
		}

		/* And a `minimal` varint in its one spelling, or each of a run:
		 * the getter refused a longer one and this did not (26.1572). */
		{
			int spelled = 1;

			err = varint_spelled(image, message, len, shape, index, depth,
			                     &spelled);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (!spelled) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}

		/* And every element of a run of structs, through its own
		 * validator, as the four backends now ask; a refusal names the
		 * run (26.789). */
		{
			situ_walk_err element = SITU_WALK_OK;

			/* Its own verdict, because `*verdict` may already hold one
			 * an earlier member set while the loop goes on to a check
			 * that outranks it -- returning on that cut the walk short
			 * and named the wrong check. */
			err = run_elements_validate(image, message, len, shape, index,
			                            depth, SITU_WALK_NONE, index,
			                            &element, why);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if (element != SITU_WALK_OK) {
				*verdict = element;
				return SITU_WALK_OK;
			}
		}

		/* A run placed by `at` is the message's bytes and not this
		 * struct's, whatever is asked of it (26.1842). */
		const uint8_t *from     = message;
		uint32_t       from_len = len;

		read_from(image, &held, &from, &from_len);

		/* A run whose keys ascend: each above the one before, compared as
		 * the four backends compare it -- bytes first byte first, or the
		 * number they spell (26.985). The run's own checks came first, so
		 * an element past the frame is not compared -- and its elements'
		 * own and an enum run's membership too, as the four and the
		 * Python walk ask them: asked ahead of them, a run out of order
		 * was CONSTRAINT where an element naming no arm made it VERSION
		 * in the other five (26.1687). */
		if (held.located_code != SITU_WALK_NONE
		    && ordered(image, index)
		    && (at / 8u > from_len || wide / 8u > from_len - at / 8u)) {
			record(why, index, SITU_WALK_NO_CHECK);
			*verdict = SITU_WALK_BOUNDS;
			return SITU_WALK_OK;
		}
		if (!ascends(image, from, from_len, index, at / 8u, wide / 8u)) {
			record(why, index, CHECK_ASCENDING);
			*verdict = SITU_WALK_CONSTRAINT;
			return SITU_WALK_OK;
		}

		/* And a `tlv` region's items fill it (26.737). Every placement asks
		 * and all but a region's answer UNSUPPORTED, there being no grammar
		 * row for them. The kinds are the nearest the image has: the frame
		 * for a cut item, the arm for one no rule admits. */
		{
			uint32_t      items = 0u;
			situ_walk_err stop  = SITU_WALK_OK;
			const uint8_t *row  = table_row(image->tlvs, image->tlv_count_,
			                                image->tlv_stride, index);

			/* `ordering = ascending`, tags outside `known`, a repeat of
			 * one admitted once and a value held to its `type` (26.741,
			 * 26.738, 26.740, 26.1167): the walk holds all four from the
			 * region's identity program and its `tlv_known` rows, and
			 * declines -- UNSUPPORTED -- where the image has neither. */
			err = tlv_walk(image, message, len, shape, index, 1, depth,
			               &items, &stop, NULL);
			if (err != SITU_WALK_OK
			                && (err != SITU_WALK_UNSUPPORTED || row != NULL)) {
				/* A region this cannot walk is a verdict it cannot give.
				 * Only a placement that is no region passes through. */
				return err;
			}
			if (err == SITU_WALK_OK && stop != SITU_WALK_OK) {
				record(why, index, stop == SITU_WALK_BOUNDS
				                   ? CHECK_FITS_FRAME : CHECK_ARM_SELECTED);
				*verdict = stop;
				return SITU_WALK_OK;
			}
		}

		/* The checks that read a *span* rather than a value, over the bytes
		 * the schema called text. A delimited member's width is its content
		 * plus its delimiter, because that is where the next member starts,
		 * and the delimiter is not part of what was called text -- every
		 * backend passes `_len` here and not `_span`. */
		{
			uint32_t span = 0u;
			for (uint32_t c = 0u; c < rows; c++) {
				const uint8_t kind = checks[c * image->constraint_stride + 12];
				if (kind == CHECK_NUL_TERMINATED || kind == CHECK_ENCODED_AS
				                || kind == CHECK_ZERO_RUN
				                || kind == CHECK_PINNED_RUN
				                || kind == CHECK_ENCODED_FROM
				                || kind == CHECK_CHARS
				                || kind == CHECK_MATCHES) {
					span += 1u;
				}
			}
			if (span > 0u) {
				uint32_t content = wide / 8u;
				if (delimiter_rules(image, index) != NULL) {
					int      terminated = 0;
					uint32_t took       = 0u;
					err = situ_walk_scan(image, message, len, index, at / 8u,
					                     &content, &terminated, &took);
					if (err == SITU_WALK_UNSUPPORTED) {
						return err;
					}
					if (err != SITU_WALK_OK) {
						record(why, index, SITU_WALK_NO_CHECK);
						*verdict = SITU_WALK_BOUNDS;
						return SITU_WALK_OK;
					}
				}
				if (at / 8u > from_len
				                || content > from_len - at / 8u) {
					record(why, index, SITU_WALK_NO_CHECK);
					*verdict = SITU_WALK_BOUNDS;
					return SITU_WALK_OK;
				}

				const uint8_t *data = from + at / 8u;
				/* What `[trim]` leaves, as every backend's check reads it
				 * (26.1836). */
				if (delimiter_rules(image, index) != NULL
				                && (held.text_flags & TEXT_PADDED) != 0u) {
					while (content > 0u && trims(image, index, data[0])) {
						data++;
						content--;
					}
					while (content > 0u
					                && trims(image, index, data[content - 1u])) {
						content--;
					}
				}
				for (uint32_t c = 0u; c < rows; c++) {
					const uint8_t *row  = checks + c * image->constraint_stride;
					const uint8_t  kind = row[12];
					int            bad  = 0;

					if (kind == CHECK_NUL_TERMINATED) {
						bad = 1;
						for (uint32_t d = 0u; d < content; d++) {
							if (data[d] == 0u) {
								bad = 0;
							}
						}
					} else if (kind == CHECK_ZERO_RUN) {
						for (uint32_t d = 0u; d < content; d++) {
							if (data[d] != row[4]) {
								bad = 1;
							}
						}
					} else if (kind == CHECK_PINNED_RUN) {
						/* A byte run pinned to one of several spellings
						 * (0052), and a token set's arms (0055). `want` is
						 * how many the packer wrote; a different number
						 * found here means this walk misread the section,
						 * which is an error about the IMAGE rather than a
						 * refusal about the message -- the Python walk
						 * raises there and this returns MALFORMED. */
						const int64_t want = i64_at(row + 4);
						uint32_t      seen = 0u;

						bad = 1;
						for (const uint8_t *one = first_pinned(image, index);
						     one != NULL
						     && one < image->pinned_runs
						              + (size_t)image->pinned_run_count
						                * image->pinned_run_stride
						     && u32_at(one) == index;
						     one += image->pinned_run_stride) {
							seen += 1u;
							if (same_run(one + 5, one[4], data, content,
							             (held.text_flags
							              & TEXT_CASE_INSENSITIVE) != 0u)) {
								bad = 0;
							}
						}
						if ((int64_t)seen != want) {
							return SITU_WALK_MALFORMED;
						}
					} else if (kind == CHECK_CHARS) {
						/* The class whole, from its four quarters, which
						 * the packer writes together for one placement
						 * (26.1099). A quarter missing is the image's
						 * fault, as a pinned run miscounted is. */
						uint64_t quarter[4] = { 0u, 0u, 0u, 0u };
						uint32_t found      = 0u;

						for (uint32_t q = 0u; q < rows; q++) {
							const uint8_t *other =
							        checks + q * image->constraint_stride;
							const uint8_t  which = other[12];

							if (which >= CHECK_CHARS
							                && which <= CHECK_CHARS_LAST) {
								quarter[which - CHECK_CHARS]
								        = (uint64_t)i64_at(other + 4);
								found += 1u;
							}
						}
						if (found != 4u) {
							return SITU_WALK_MALFORMED;
						}
						for (uint32_t d = 0u; d < content && !bad; d++) {
							const uint8_t b = data[d];

							bad = ((quarter[b >> 6] >> (b & 63u)) & 1u) == 0u;
						}
					} else if (kind == CHECK_MATCHES) {
						const int ok = grammar_accepts(image,
						                               i64_at(row + 4),
						                               data, content);

						if (ok < 0) {
							return SITU_WALK_MALFORMED;
						}
						bad = !ok;
					} else if (kind == CHECK_ENCODED_AS) {
						const int ok = encoded_ok(data, content,
						                          i64_at(row + 4));

						if (ok < 0) {
							return SITU_WALK_UNSUPPORTED;
						}
						bad = !ok;
					} else if (kind == CHECK_ENCODED_FROM) {
						/* The schema did not name the encoding, so the
						 * message does (0058). `want` is where it says
						 * so -- another placement in this same struct --
						 * and the arm it selects is what to check. */
						const int64_t want  = i64_at(row + 4);
						int           found = 0;
						int           cut   = 0;
						int64_t       how   = 0;
						int           ok;

						err = declared_encoding(image, message, len, shape,
						                        (uint32_t)want, &found, &cut,
						                        &how);
						if (err != SITU_WALK_OK) {
							return err;
						}
						if (cut) {
							record(why, (uint32_t)want,
							       SITU_WALK_NO_CHECK);
							*verdict = SITU_WALK_BOUNDS;
							return SITU_WALK_OK;
						}
						if (!found) {
							continue;
						}
						ok = encoded_ok(data, content, how);
						if (ok < 0) {
							return SITU_WALK_UNSUPPORTED;
						}
						bad = !ok;
					} else {
						continue;
					}

					if (bad) {
						record(why, index, kind == CHECK_ZERO_RUN && row[4] != 0u
						                   ? CHECK_MUST_BE_ONE : kind);
						*verdict = SITU_WALK_CONSTRAINT;
						return SITU_WALK_OK;
					}
				}
			}
		}

		/* A nibble above nine, whether or not the member has a row: the
		 * getter decodes regardless, so only this can see it (26.1138). */
		{
			int digits_ok = 1;

			err = bcd_stored_ok(image, message, len, shape, index, depth,
			                    &digits_ok);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				*verdict = SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}
			if (!digits_ok) {
				record(why, index, SITU_WALK_NO_CHECK);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}

		for (uint32_t c = 0u; c < rows; c++) {
			const uint8_t *row   = checks + c * image->constraint_stride;
			const int64_t  want  = i64_at(row + 4);
			const uint8_t  kind  = row[12];

			if (kind == CHECK_TERMINATED || kind == CHECK_NUL_TERMINATED
			                || kind == CHECK_FITS_FRAME
			                || kind == CHECK_ENCODED_AS
			                || kind == CHECK_ZERO_RUN
			                || kind == CHECK_PINNED_RUN
			                || kind == CHECK_ENCODED_FROM
			                || kind == CHECK_ENCODING_ARM
			                || kind == CHECK_ARM_SELECTED
			                || kind == CHECK_PAD_LENGTH_MIN
			                || kind == CHECK_PAD_LENGTH_MAX
			                || kind == CHECK_ENUM_EACH
			                || kind == CHECK_MATCHES
			                || kind == CHECK_ELEMENTS_MAX
			                || kind == CHECK_IS_FLOAT
			                || (kind >= CHECK_CHARS
			                    && kind <= CHECK_CHARS_LAST)) {
				continue;	/* asked above, over the span rather than a value */
			}

			uint64_t value = 0u;
			/* Not for the SPELLING row: `[minimal]` asks how the digits
			 * are written, before anything asks what they are worth, as
			 * the runtime's `situ_digits_minimal` does. Parsing first
			 * named `a5` non-minimal where the Python walk and every
			 * backend call it not a number (26.1078). */
			err = kind == CHECK_DIGITS_MINIMAL ? SITU_WALK_OK
			      : situ_walk_read(image, message, len, shape, index, &value);
			if (err == SITU_WALK_UNSUPPORTED) {
				return err;
			}
			if (err != SITU_WALK_OK) {
				/* The kind only where the CHECK is what refused. For a
				 * text number a read that fails is the digits failing, so
				 * the check names it; for any other member the READ
				 * failed and no check was reached -- naming whichever row
				 * the loop happened to be on would attribute a bounds
				 * refusal to a `[min]` that never ran, which is what the
				 * Python walk records as no check at all. */
				const int digits_failed = !(err == SITU_WALK_BOUNDS
				                            && held.size_code != SITU_WALK_NONE)
				                          && (kind == CHECK_DIGITS_VALID
				                           || kind == CHECK_DIGITS_MINIMAL);

				record(why, index,
				       digits_failed ? kind : SITU_WALK_NO_CHECK);
				*verdict = digits_failed
				         ? SITU_WALK_CONSTRAINT : SITU_WALK_BOUNDS;
				return SITU_WALK_OK;
			}

			int64_t bound = want;
			uint8_t asked = kind;

			if (kind >= CHECK_MUST_EQ_BY && kind <= CHECK_MAXIMUM_BY) {
				walk_ctx  ctx    = {image, message, len, shape, depth};
				walk_from anchor = {image, message, len, shape, index, depth};

				err = eval_lazy(image, (uint32_t)want, ctx_load, &ctx,
				                remaining_from_member, &anchor, 0, 0, &bound);
				if (err == SITU_WALK_UNSUPPORTED) {
					return err;
				}
				if (err != SITU_WALK_OK) {
					record(why, index, SITU_WALK_NO_CHECK);
					*verdict = SITU_WALK_BOUNDS;
					return SITU_WALK_OK;
				}
				asked = (uint8_t)(kind - CHECK_BY);
			}

			int broken = 0;
			const int is_signed = (held.flags & FLAG_SIGNED) != 0u;
			const int is_float  = value_is_float(image, checks, rows);
			switch (asked) {
			case CHECK_MUST_EQ:
				broken = is_float
				       ? float_breaks(value, held.element_bits, asked, bound)
				       : compare_value(value, is_signed, bound) != 0;
				break;
			case CHECK_MINIMUM:
				broken = is_float
				       ? float_breaks(value, held.element_bits, asked, bound)
				       : compare_value(value, is_signed, bound) < 0;
				break;
			case CHECK_MAXIMUM:
				broken = is_float
				       ? float_breaks(value, held.element_bits, asked, bound)
				       : compare_value(value, is_signed, bound) > 0;
				break;
			case CHECK_MUST_BE_ZERO:
				broken = (value != 0u);
				break;
			case CHECK_MUST_BE_ONE:
				broken = compare_value(value, is_signed, want) != 0;
				break;
			case CHECK_ENUM_KNOWN:
				broken = !enum_admits(image, (uint32_t)want, (int64_t)value);
				break;
			case CHECK_DIGITS_VALID:
				/* The read has already parsed the digits; what is left is
				 * the declared domain the row carries. The row carries the
				 * ceiling only: a signed number's floor is derived from it,
				 * the two being one number in two's complement. */
				if ((held.flags & FLAG_SIGNED) != 0u) {
					broken = ((int64_t)value > want
					          || (int64_t)value < -want - 1);
				} else {
					broken = (value > (uint64_t)want);
				}
				break;
			case CHECK_DIGITS_MINIMAL:
				broken = 0;	/* the spelling, checked below */
				break;
			default:
				return SITU_WALK_UNSUPPORTED;
			}

			if (kind == CHECK_DIGITS_MINIMAL) {
				const uint8_t *digits = NULL;
				uint32_t       count_of = 0u;
				err = minimal_digits(image, message, len, shape, index,
				                     depth, &digits, &count_of);
				if (err == SITU_WALK_UNSUPPORTED) {
					return err;
				}
				if (err != SITU_WALK_OK) {
					record(why, index, kind);
					*verdict = SITU_WALK_CONSTRAINT;
					return SITU_WALK_OK;
				}
				broken = !spelled(digits, count_of, want,
				                  (held.flags & FLAG_SIGNED) != 0u);
			}

			if (broken) {
				record(why, index, asked);
				*verdict = SITU_WALK_CONSTRAINT;
				return SITU_WALK_OK;
			}
		}
	}

	/* What the schema refuses this message over (0051). Last, after every
	 * member check, and the other four descriptions put theirs in the same
	 * place: a member that is wrong is the more specific answer, and order
	 * decides which code comes back.
	 *
	 * `refuse` only. `warn` and `note` say something about a message that
	 * conforms, and neither belongs in a verdict.
	 *
	 * Nothing is recorded in `why`: that names a member and a check kind,
	 * and a message has neither. The packer clears this struct's
	 * `validatable` bit where it could not encode a `refuse`, so a program
	 * reached here is one that was encodable -- and one that will not RUN
	 * is `UNSUPPORTED` rather than a verdict, which is what saying OK would
	 * silently become. */
	for (uint32_t m = 0u; m < image->message_count; m++) {
		const uint8_t *row = image->messages + m * image->message_stride;
		if (u32_at(row + 8) != shape || row[16] != 0u) {
			continue;
		}

		walk_ctx      ctx  = {image, message, len, shape, depth};
		int64_t       held = 0;
		situ_walk_err eval_err  = situ_walk_eval(image, u32_at(row + 12),
		                                    ctx_load, &ctx, (int64_t)len,
		                                    &held);
		if (eval_err != SITU_WALK_OK) {
			return eval_err;
		}
		if (held) {
			*verdict = SITU_WALK_CONSTRAINT;
			return SITU_WALK_OK;
		}
	}

	{
		situ_walk_err followed = follow_walk(image, message, len, shape,
		                                     depth, verdict);

		/* Named on the run followed, as `report` names it: the chain is
		 * that run's, and nothing else recorded it (26.1486). */
		if (followed == SITU_WALK_OK && *verdict != SITU_WALK_OK) {
			for (uint32_t i = 0u; i < image->follow_count; i++) {
				const uint8_t *one = image->follows
				                     + (size_t)i * image->follow_stride;

				if (u32_at(one) == shape) {
					record(why, u32_at(one + 4), CHECK_FOLLOW);
				}
			}
		}
		return followed;
	}
}

situ_walk_err situ_walk_bytes(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t index,
                              const uint8_t **out, uint32_t *count)
{
	uint32_t start = 0u;
	uint32_t width = 0u;
	situ_walk_placement held;
	situ_walk_err err = situ_walk_placement_at(image, index, &held);

	if (err != SITU_WALK_OK) {
		return err;
	}
	/* A parameter has no bytes in the message (decision 0050). Its span is
	 * zero and its offset is the next member's, so the obvious answer is an
	 * empty run pointing at that member -- a caller reaching for the bytes
	 * of an argument has asked the wrong question and should be told so,
	 * rather than handed an empty answer that looks like a short one.
	 * `situ_walk_read` is the reader for it. */
	if ((held.text_flags & SITU_WALK_PARAMETER) != 0u) {
		return SITU_WALK_UNSUPPORTED;
	}
	err = situ_walk_offset_bits(image, message, len, shape, index, &start);
	if (err != SITU_WALK_OK) {
		return err;
	}
	err = situ_walk_size_bits(image, message, len, shape, index, &width);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (start % 8u || width % 8u) {
		return SITU_WALK_UNSUPPORTED;	/* a run that does not start on a byte */
	}

	start /= 8u;
	width /= 8u;
	if (start > len || width > len - start) {
		return SITU_WALK_BOUNDS;
	}

	*out   = message + start;
	*count = width;
	return SITU_WALK_OK;
}

/* `image_kind`: a placement's `kind` byte. A marker is 2, from the packer's
 * `field 0, reserved 1, marker 2, region 3`. */
#define KIND_MARKER 2u

/* Whether `held` is one of the literals that say little for marker
 * placement `index`: one row per such literal, where a format writes more
 * than one for an order -- pcap's microsecond and nanosecond magics
 * (26.975). The scan the walker always made, taking every row. */
static int says_little(const situ_walk_image *image, uint32_t index,
                       uint64_t held)
{
	for (uint32_t i = 0u; i < image->marker_count; i++) {
		const uint8_t *row = image->markers + i * image->marker_stride;
		if (u32_at(row) == index && held == (uint64_t)i64_at(row + 4)) {
			return 1;
		}
	}
	return 0;
}

situ_walk_err situ_walk_marker(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index,
                               uint32_t *little)
{
	situ_walk_placement placement;
	situ_walk_err err = situ_walk_placement_at(image, index, &placement);
	if (err != SITU_WALK_OK) {
		return err;
	}
	const int handed = (placement.text_flags & SITU_WALK_PARAMETER) != 0u;
	if (placement.kind != KIND_MARKER && !handed) {
		return SITU_WALK_UNSUPPORTED;	/* not an endian marker */
	}

	/* The `little` sentinel this marker's field is compared against. The
	 * markers table is keyed by placement; a marker with no row is an image
	 * that carries the member and not the question, which this build cannot
	 * answer rather than answer wrongly. */
	int found = 0;
	for (uint32_t i = 0u; i < image->marker_count; i++) {
		const uint8_t *row = image->markers + i * image->marker_stride;
		if (u32_at(row) == index) {
			found = 1;
			break;
		}
	}
	if (!found) {
		return SITU_WALK_UNSUPPORTED;
	}

	/* A parameter typed by a marker (`parameter magic order;`): the
	 * caller's marker as the caller read it, which is the argument. */
	if (handed) {
		uint64_t given = 0u;
		err = argument_of(image, shape, index, &given);
		if (err != SITU_WALK_OK) {
			return err;
		}
		*little = says_little(image, index, given) ? 1u : 0u;
		return SITU_WALK_OK;
	}

	uint32_t start = 0u;
	uint32_t width = 0u;
	err = situ_walk_offset_bits(image, message, len, shape, index, &start);
	if (err != SITU_WALK_OK) {
		return err;
	}
	err = situ_walk_size_bits(image, message, len, shape, index, &width);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (start % 8u || width % 8u || width == 0u || width > 64u) {
		return SITU_WALK_UNSUPPORTED;
	}

	start /= 8u;
	width /= 8u;
	if (start > len || width > len - start) {
		return SITU_WALK_BOUNDS;	/* the frame does not reach the marker */
	}

	/* Read big-endian, whatever the marker turns out to say: the marker is
	 * what decides byte order, so it cannot be read in the order it is
	 * about -- the same rule the generated code and the Python walker keep. */
	uint64_t held = 0u;
	for (uint32_t b = 0u; b < width; b++) {
		held = (held << 8) | message[start + b];
	}
	*little = says_little(image, index, held) ? 1u : 0u;
	return SITU_WALK_OK;
}


/* The region record for a member, or NULL. `<IIIB3x` -- placement, owner,
 * codec, flags -- keyed by placement, so this is the same linear scan the
 * marker probe makes over its own table. A member inside a region has one,
 * and so does a region member itself: a region names itself, so its owner
 * is the region and a gate's interior is every member whose owner is it. */
static const uint8_t *region_row(const situ_walk_image *image, uint32_t index)
{
	for (uint32_t i = 0u; i < image->region_count; i++) {
		const uint8_t *row = image->regions + i * image->region_stride;
		if (u32_at(row) == index) {
			return row;
		}
	}
	return NULL;
}

/* Whether a member from `first` to `index` is a coded or sealed region
 * holding a varint: its width is in the plaintext, so neither the region's
 * extent nor anything after it is placed from these bytes (26.570,
 * 26.1737). `walk.py` raises `Unplaceable` at the varint for the same. */
static int behind_codec_output(const situ_walk_image *image, uint32_t first,
                               uint32_t index)
{
	for (uint32_t i = 0u; i < image->region_count; i++) {
		const uint8_t *row   = image->regions + i * image->region_stride;
		const uint32_t owner = u32_at(row + 4);

		if (owner >= first && owner <= index
		    && u32_at(row + 8) != SITU_WALK_NONE
		    && varint_rules(image, u32_at(row)) != NULL) {
			return 1;
		}
	}
	return 0;
}

/* Whether placement `index` is one of `shape`'s own members, or inside a
 * region one of them holds, however deep -- `walk.py`'s `_of_the_struct`.
 * A tag's span runs over placement indices, and a sealed region's members
 * are numbered after other structs' arms (26.1678). */
static int of_the_struct(const situ_walk_image *image, uint32_t shape,
                         uint32_t index)
{
	uint32_t first = 0u, count = 0u;

	if (situ_walk_members(image, shape, &first, &count) != SITU_WALK_OK) {
		return 0;
	}
	for (uint32_t step = 0u; step <= image->region_count; step++) {
		const uint8_t *row;

		if (index >= first && index - first < count) {
			return 1;
		}
		row = region_row(image, index);
		if (row == NULL || u32_at(row + 4) == SITU_WALK_NONE
		                || u32_at(row + 4) == index) {
			return 0;
		}
		index = u32_at(row + 4);
	}
	return 0;
}

/* The last OWN member a tag's span reaches: `last` where it is one of the
 * struct's own members, else the region holding it -- `walk.py`'s
 * `_covered_overruns` asks the same (26.1140). `last` where neither says. */
static uint32_t own_tail(const situ_walk_image *image, uint32_t shape,
                         uint32_t last)
{
	uint32_t       first = 0u, count = 0u;
	const uint8_t *row;

	if (situ_walk_members(image, shape, &first, &count) != SITU_WALK_OK
	                || (last >= first && last - first < count)) {
		return last;
	}
	row = region_row(image, last);
	if (row == NULL || u32_at(row + 4) == SITU_WALK_NONE) {
		return last;
	}
	return u32_at(row + 4);
}

/* The member a tag's span is measured by: the region where `index` is inside
 * a coded or sealed one, since the tag covers what is on the wire and the
 * member's own size is the interior's -- `_covered_span` asks the same
 * (26.1071, 26.1823). */
static uint32_t on_the_wire(const situ_walk_image *image, uint32_t index)
{
	const uint8_t *row = index == SITU_WALK_NONE ? NULL
	                                             : region_row(image, index);

	if (row == NULL || u32_at(row + 8) == SITU_WALK_NONE
	                || u32_at(row + 4) == SITU_WALK_NONE) {
		return index;
	}
	return u32_at(row + 4);
}

situ_walk_err situ_walk_gate(const situ_walk_image *image, uint32_t index,
                             uint32_t *opened, uint32_t *refused)
{
	situ_walk_placement placement;
	situ_walk_err err = situ_walk_placement_at(image, index, &placement);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (placement.kind != KIND_REGION) {
		return SITU_WALK_UNSUPPORTED;	/* not a region member */
	}

	const uint8_t *row = region_row(image, index);
	if (row == NULL) {
		return SITU_WALK_UNSUPPORTED;	/* the image carries no gate for it */
	}
	/* Bit 0 sealed, bit 1 `[allow_unverified_read]`. An `authenticated`
	 * region is not a gate, and a waived one has no gate to open -- both are
	 * refused rather than answered, which is what `report._gates` does.
	 * Bit 2: the interior declares checks this image does not carry, so
	 * the open's verdict depends on bytes it cannot judge (26.1465). */
	const uint8_t flags = row[12];
	if ((flags & 1u) == 0u || (flags & 2u) != 0u || (flags & 4u) != 0u) {
		return SITU_WALK_UNSUPPORTED;
	}

	*opened  = 1u;
	*refused = 1u;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_gated(const situ_walk_image *image, uint32_t gate,
                              uint32_t ordinal, uint32_t *out_index)
{
	situ_walk_placement gate_placement;
	situ_walk_err err = situ_walk_placement_at(image, gate, &gate_placement);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (gate_placement.kind != KIND_REGION) {
		return SITU_WALK_UNSUPPORTED;
	}

	uint32_t seen = 0u;
	for (uint32_t index = 0u; index < image->placement_count; index++) {
		if (index == gate) {
			continue;
		}
		const uint8_t *row = region_row(image, index);
		if (row == NULL || u32_at(row + 4) != gate) {
			continue;		/* not owned by this gate */
		}
		situ_walk_placement held;
		if (situ_walk_placement_at(image, index, &held) != SITU_WALK_OK) {
			return SITU_WALK_MALFORMED;
		}
		/* Only plain scalars, the subset `report._gated` renders: a run, a
		 * `[secret]` array with no accessor, a delimited field and a text
		 * number are each spelled a way this comparison does not cover. */
		if (held.kind != 0u			/* FIELD */
		    || (held.flags & SITU_WALK_IS_TAG) != 0u
		    || held.array_count != SITU_WALK_NONE
		    || held.size_code != SITU_WALK_NONE
		    || held.radix != 0u
		    || held.element_bits == SITU_WALK_NONE
		    || held.element_bits > 64u
		    || delimiter_rules(image, index) != NULL
		    || is_an_arm(image, index)) {
			continue;
		}
		if (seen == ordinal) {
			*out_index = index;
			return SITU_WALK_OK;
		}
		seen++;
	}
	return SITU_WALK_BOUNDS;		/* ordinal past the last interior scalar */
}

/* -- the expression evaluator ------------------------------------------- */

#define OP_END 0x00u
#define OP_PUSH 0x01u
#define OP_FIELD 0x02u
#define OP_REMAINING 0x03u
#define OP_SIZE 0x04u
#define OP_OFFSET 0x05u
#define OP_COUNT 0x06u
#define OP_ARG_FIELD 0x07u
#define OP_FIELD_IN 0x08u
#define OP_TAG 0x09u
#define OP_PART 0x1Du	/* + u8 slot: a decoded tag part (26.1262) */
#define OP_SUM 0x0Au
#define OP_HERE 0x0Bu
/* The rest of the program computes as a named value does (26.1059): modulo
 * 2^64 on the bits, `/` `%` `>>` unsigned, `/` and `%` by zero 0. */
#define OP_WRAP 0x0Cu
/* Whether a token member spells one arm (26.1082): a u32 placement, a flags
 * byte, a length byte and that many bytes. */
#define OP_SPELLS 0x0Du
#define OP_LOOKUP 0x34u
/* A `let` by its row in the lets section (26.1102), a u32 operand. */
#define OP_LET 0x0Eu
/* A rule over a run's elements (26.1170): + u32 row. */
#define OP_RULE 0x0Fu
#define OP_MATCHES 0x28u	/* + u32 placement, u32 grammar offset (26.1493) */
/* `OP_FIELD_IN` for a struct at a dynamic offset (26.1178): + u32 member,
 * u32 placement, i32 base -- the member's offset, asked now, joins the
 * base. */
#define OP_FIELD_AT 0x1Cu
/* A base, popped, to where a member of the struct there sits, and to the
 * field there: a path with more than one struct the message places, or one
 * into a struct at the frame's start (26.1393). + u32 member, placement. */
#define OP_OFFSET_IN 0x1Eu
#define OP_FIELD_FROM 0x1Fu
/* One element of a run, its index popped (26.1895): + u32 run, u32 field or
 * none, u32 where in the element the struct holding that field starts. */
#define OP_ELEMENT 0x29u
#define OP_ELEMENT_IN 0x2Bu
/* Which element of a run is being handed its arguments (26.1897). */
#define OP_INDEX 0x2Au
#define OP_TALLY 0x2Cu

/* Whether a run's size program states BYTES rather than a count of
 * elements. The bare `x[remaining]` is the only form that does, and it
 * compiles to exactly `REMAINING, END`: the test is that the program IS
 * remaining, not that it mentions it, because `remaining / 2` is an
 * element count that merely opens with the same opcode. `walk.py`'s
 * `_sizes_in_bytes` is the same two comparisons and says why at length. */
static int size_code_is_bytes(const situ_walk_image *image, uint32_t code_at)
{
	return code_at != SITU_WALK_NONE
	       && (uint64_t)code_at + 1u < image->code_len
	       && image->code[code_at] == OP_REMAINING
	       && image->code[code_at + 1u] == OP_END;
}

/* The most a count read from a message is held to. The backends hold each
 * value a length is computed from to 2^31 - 1 (26.921) and the length itself
 * to 32 bits, so a count that is one of the message's numbers stops at the
 * first, and a sum or a product of them at the second (26.1927). `walk.py`'s
 * `_count_most` is the same walk; it ends because every step advances. */
static uint32_t count_most(const situ_walk_image *image, uint32_t code_at)
{
	uint64_t at    = code_at;
	int      grown = 0;

	while (at < image->code_len && image->code[at] != OP_END) {
		switch (image->code[at]) {
		case 0x10u:	/* ADD */
		case 0x12u:	/* MUL */
			grown = 1;
			at   += 1u;
			break;
		case 0x11u:	/* SUB */
			at += 1u;
			break;
		case OP_FIELD:
			at += 5u;
			break;
		case OP_PUSH:
		case OP_FIELD_IN:
			at += 9u;
			break;
		default:
			return 0x7fffffffu;
		}
	}
	return grown ? UINT32_MAX : 0x7fffffffu;
}

#define STACK_DEPTH 32u

situ_walk_err situ_walk_eval(const situ_walk_image *image, uint32_t at,
                             situ_walk_load load, void *ctx,
                             int64_t remaining, int64_t *out)
{
	/* No tag, which is every program but a `tlv` selector. `eval_tagged`
	 * refuses `OP_TAG` in that case rather than substituting a value: a
	 * selector evaluated without one would pick a rule, confidently, for
	 * an item nobody read. */
	return eval_tagged(image, at, load, ctx, remaining, 0, 0, out);
}


/* The constant thunk, for every caller that already holds the figure.

   A caller whose `remaining` costs nothing to compute passes it as a value
   still, and only the three that would have to walk the frame for it pass a
   real thunk. Boxing the constant rather than branching on a null pointer
   keeps one path through `OP_REMAINING`: a second path is a second place for
   the two walkers to disagree. */
static situ_walk_err remaining_held(void *raw, int64_t *out)
{
	*out = *(const int64_t *)raw;
	return SITU_WALK_OK;
}


static situ_walk_err eval_tagged(const situ_walk_image *image, uint32_t at,
                                 situ_walk_load load, void *ctx,
                                 int64_t remaining, int have_tag, uint64_t tag,
                                 int64_t *out)
{
	int64_t held = remaining;

	return eval_lazy(image, at, load, ctx, remaining_held, &held, have_tag,
	                 tag, out);
}

static situ_walk_err eval_parted(const situ_walk_image *image, uint32_t at,
                                 situ_walk_load load, void *ctx,
                                 int64_t remaining, uint64_t tag,
                                 const int64_t *parts, uint32_t part_count,
                                 int64_t *out)
{
	int64_t held = remaining;

	return eval_parts(image, at, load, ctx, remaining_held, &held, 1, tag,
	                  parts, part_count, out, NULL);
}


/* The offset asked for only if the program names `remaining`. */
/* Where an arm's `remaining` ends: with its variant, where that states its
 * size and the frame goes further (26.1040, 26.1425). `walk._remaining_start`
 * is this. */
static situ_walk_err sized_variant_end(const walk_from *held, uint32_t from,
                                       uint32_t *end)
{
	const situ_walk_image *image = held->image;
	uint32_t first = 0u, count = 0u;

	if (situ_walk_members(image, held->shape, &first, &count)
	                != SITU_WALK_OK) {
		return SITU_WALK_OK;
	}
	for (uint32_t i = first; i < first + count; i++) {
		uint32_t            arms = 0u;
		uint32_t            wide = 0u;
		const uint8_t      *rows = arm_rows(image, i, &arms);
		situ_walk_placement variant;

		if (rows == NULL
		                || situ_walk_placement_at(image, i, &variant)
		                   != SITU_WALK_OK
		                || variant.size_code == SITU_WALK_NONE) {
			continue;
		}
		for (uint32_t a = 0u; a < arms; a++) {
			if (u32_at(rows + a * image->arm_stride + 4u) != held->index) {
				continue;
			}
			const situ_walk_err err = size_bits_deep(image, held->message,
			                                         held->len, held->shape,
			                                         i, held->depth, &wide);
			if (err != SITU_WALK_OK) {
				return err;
			}
			if ((uint64_t)from + wide / 8u < *end) {
				*end = from + wide / 8u;
			}
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_OK;
}

static situ_walk_err remaining_from_member(void *raw, int64_t *out)
{
	const walk_from *held = (const walk_from *)raw;
	uint32_t         from = 0u;
	situ_walk_err    err  = offset_bits_deep(held->image, held->message,
	                                         held->len, held->shape,
	                                         held->index, held->depth,
	                                         &from);

	if (err != SITU_WALK_OK) {
		return err;
	}
	from /= 8u;
	uint32_t            end  = held->len;
	situ_walk_placement one;

	/* Placed by `at`, it runs to the message's end and not to this frame's
	 * (26.1842). */
	err = situ_walk_placement_at(held->image, held->index, &one);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (one.located_code != SITU_WALK_NONE) {
		if (held->image->root != NULL) {
			end = held->image->root_len;
		}
		*out = (int64_t)(end > from ? end - from : 0u);
		return SITU_WALK_OK;
	}
	err = sized_variant_end(held, from, &end);
	if (err != SITU_WALK_OK) {
		return err;
	}
	*out = (int64_t)(end > from ? end - from : 0u);
	return SITU_WALK_OK;
}


static situ_walk_err arm_limit(const situ_walk_image *image,
                               const uint8_t *message, uint32_t len,
                               uint32_t shape, uint32_t index,
                               uint32_t depth, uint32_t at, uint32_t *end)
{
	const walk_from held = {image, message, len, shape, index, depth};

	*end = len;
	return is_an_arm(image, index) ? sized_variant_end(&held, at, end)
	                               : SITU_WALK_OK;
}

static situ_walk_err arm_scan(const situ_walk_image *image,
                              const uint8_t *message, uint32_t len,
                              uint32_t shape, uint32_t index,
                              uint32_t depth, uint32_t at,
                              uint32_t *content, int *terminated,
                              uint32_t *took)
{
	uint32_t            end = len;
	const situ_walk_err err = arm_limit(image, message, len, shape, index,
	                                    depth, at, &end);

	return err != SITU_WALK_OK ? err
	       : situ_walk_scan(image, message, end, index, at, content,
	                        terminated, took);
}

/* A value as walk.py holds it -- an integer -- within what a program can
 * reach: a magnitude and a sign. An UNSIGNED field past INT64_MAX reads
 * here as itself rather than as a negative number, and arithmetic over it
 * stays exact, so `max(largesize, 16) - 16` over a 64-bit size past 2^63
 * is that size less sixteen, past any frame, as walk.py and the four
 * backends compute it -- where 26.1148's whole-program flag knew only
 * that nothing since the load had shrunk a value, and `max` and `-` both
 * may, so the bits came back and read as a small length (26.1179). A
 * positive magnitude saturates at 2^64 - 1, which is past any frame too.
 */
typedef struct {
	int      neg;
	uint64_t mag;
} exact_value;

/* Whether a loaded value is an UNSIGNED field's past INT64_MAX: its bits
 * read negative and its placement is not signed. */
static int loaded_big(const situ_walk_image *image, uint32_t index,
                      int64_t value)
{
	situ_walk_placement held;

	return value < 0
	    && situ_walk_placement_at(image, index, &held) == SITU_WALK_OK
	    && (held.flags & FLAG_SIGNED) == 0u;
}

/* What a slot of a program's stack may be beside its 64 bits: an unsigned
 * value past INT64_MAX, and one past what either reading holds. */
#define SLOT_BIG  1
#define SLOT_OVER 2

static exact_value exact_of(int64_t bits, int big)
{
	exact_value v;

	if (big || bits >= 0) {
		v.neg = 0;
		v.mag = (uint64_t)bits;
	} else {
		v.neg = 1;
		v.mag = 0u - (uint64_t)bits;
	}
	return v;
}

/* Back to a stack slot: `*big` where it is past INT64_MAX. A negative
 * past INT64_MIN cannot be reached from these operands and is held at
 * INT64_MIN. */
static int64_t exact_slot(exact_value v, int *big)
{
	*big = 0;
	if (v.neg) {
		if (v.mag > (uint64_t)INT64_MAX + 1u) {
			return INT64_MIN;
		}
		return (int64_t)(0u - v.mag);
	}
	if (v.mag > (uint64_t)INT64_MAX) {
		*big = 1;
	}
	return (int64_t)v.mag;
}

static exact_value exact_add(exact_value a, exact_value b)
{
	exact_value r;

	if (a.neg == b.neg) {
		r.neg = a.neg;
		r.mag = (a.mag > UINT64_MAX - b.mag) ? UINT64_MAX : a.mag + b.mag;
		return r;
	}
	if (a.mag >= b.mag) {
		r.neg = a.neg;
		r.mag = a.mag - b.mag;
	} else {
		r.neg = b.neg;
		r.mag = b.mag - a.mag;
	}
	if (r.mag == 0u) {
		r.neg = 0;
	}
	return r;
}

static int exact_cmp(exact_value a, exact_value b)
{
	if (a.neg != b.neg) {
		return a.neg ? -1 : 1;
	}
	if (a.mag == b.mag) {
		return 0;
	}
	return ((a.mag < b.mag) != a.neg) ? -1 : 1;
}

static situ_walk_err read_whole(const situ_walk_image *image, uint32_t code,
                                walk_ctx *ctx, int64_t *value, int *past)
{
	*past = 0;
	if ((uint64_t)code + 6u <= image->code_len && image->code[code] == OP_FIELD
	    && image->code[code + 5u] == OP_END) {
		const uint32_t      index = u32_at(image->code + code + 1u);
		const situ_walk_err err   = ctx_load(ctx, SITU_WALK_ASK_VALUE, index,
		                                     0, value);

		if (err == SITU_WALK_OK) {
			*past = loaded_big(image, index, *value);
		}
		return err;
	}
	return situ_walk_eval(image, code, ctx_load, ctx, (int64_t)ctx->len,
	                      value);
}

static situ_walk_err eval_lazy(const situ_walk_image *image, uint32_t at,
                               situ_walk_load load, void *ctx,
                               walk_remaining_fn remaining_of,
                               void *remaining_ctx, int have_tag,
                               uint64_t tag, int64_t *out)
{
	return eval_parts(image, at, load, ctx, remaining_of, remaining_ctx,
	                  have_tag, tag, NULL, 0u, out, NULL);
}

static situ_walk_err eval_parts(const situ_walk_image *image, uint32_t at,
                                situ_walk_load load, void *ctx,
                                walk_remaining_fn remaining_of,
                                void *remaining_ctx, int have_tag,
                                uint64_t tag, const int64_t *parts,
                                uint32_t part_count, int64_t *out, int *past)
{
	int64_t  stack[STACK_DEPTH];
	/* Which slots hold an UNSIGNED value past INT64_MAX, whose bits read
	 * as a negative number (26.1148, 26.1156, 26.1179). */
	int      big[STACK_DEPTH];
	/* And, where `SLOT_OVER` stands beside that, the low 64 bits of a value
	 * past what a slot holds, which is all a mask of it asks for
	 * (26.1996). */
	uint64_t low[STACK_DEPTH];
	unsigned depth = 0u;
	uint32_t pc    = at;
	int      wrapping = 0;

	/* The loop terminates because the program counter only ever advances
	 * and the program has a length: that is section 10 being total, and it
	 * is why there is no step limit here (0026). */
	while (pc < image->code_len) {
		const uint8_t op = image->code[pc];
		pc++;

		if (op == OP_END) {
			if (depth != 1u) {
				return SITU_WALK_MALFORMED;
			}
			*out = stack[0];
			/* A value past INT64_MAX measures past any frame, as walk.py
			 * and the four backends measure it: saturated. A compact size
			 * of 2^63 read below zero and a length read that as nothing,
			 * so bitcoin's `script[script_length]` was empty and the
			 * message accepted (26.1148); `d[n + 1]` over an `n` of 2^64 -
			 * 1 wrapped to exactly zero (26.1156); `max(largesize, 16) -
			 * 16` came back small (26.1179). A named value's wrapping
			 * arithmetic keeps its bits, which are what it means. */
			if (past != NULL) {
				*past = big[0] & SLOT_BIG;
			} else if ((big[0] & SLOT_BIG) && !wrapping) {
				*out = INT64_MAX;
			}
			return SITU_WALK_OK;
		}

		if (op == OP_WRAP) {
			wrapping = 1;
			continue;
		}

		if (op == OP_PUSH) {
			if (pc + 8u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			big[depth] = 0;
			stack[depth++] = i64_at(image->code + pc);
			pc += 8u;
			continue;
		}

		if (op == OP_FIELD) {
			if (pc + 4u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			int64_t value = 0;
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			const situ_walk_err err = load(ctx, SITU_WALK_ASK_VALUE,
			                               u32_at(image->code + pc), 0,
			                               &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth] = loaded_big(image, u32_at(image->code + pc), value);
			stack[depth++] = value;
			pc += 4u;
			continue;
		}

		if (op == OP_REMAINING) {
			int64_t             word = 0;
			const situ_walk_err err  = remaining_of(remaining_ctx, &word);

			if (depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth] = 0;
			stack[depth++] = word;
			continue;
		}

		/* The raw tag of the `tlv` item being measured (9.5). Ambient the
		 * way `OP_REMAINING` is: a selector is arithmetic over the tag --
		 * protobuf's is `tag & 0x7` -- and the tag is not a field anything
		 * can be addressed by, so there is no index to load it through. */
		if (op == OP_TAG) {
			if (!have_tag || depth >= STACK_DEPTH) {
				return SITU_WALK_UNSUPPORTED;
			}
			big[depth] = 0;
			stack[depth++] = (int64_t)tag;
			continue;
		}

		/* A decoded tag part by its slot (26.1262), what a region whose
		 * parts are read on from after the tag compiles over. Declined
		 * where none were handed, as a tag is. */
		if (op == OP_PART) {
			if (pc >= image->code_len) {
				return SITU_WALK_MALFORMED;
			}
			const uint32_t slot = image->code[pc];
			pc += 1u;
			if (parts == NULL || slot >= part_count
			                || depth >= STACK_DEPTH) {
				return SITU_WALK_UNSUPPORTED;
			}
			big[depth] = 0;
			stack[depth++] = parts[slot];
			continue;
		}

		/* `index`, asked of the caller as `offset(s)` is and refused by
		 * one that has none (26.1897). */
		if (op == OP_INDEX) {
			int64_t nth = 0;

			if (load == NULL || depth >= STACK_DEPTH) {
				return SITU_WALK_UNSUPPORTED;
			}
			const situ_walk_err asked = load(ctx, SITU_WALK_ASK_INDEX, 0u, 0,
			                                 &nth);
			if (asked != SITU_WALK_OK) {
				return asked;
			}
			big[depth] = 0;
			stack[depth++] = nth;
			continue;
		}

		/* `offset(s)`: where this frame starts in the message (26.1045),
		 * asked of the caller, who alone knows the root. A caller that
		 * cannot answer refuses, as for a tag, rather than say zero. */
		if (op == OP_HERE) {
			int64_t word = 0;

			if (load == NULL || depth >= STACK_DEPTH) {
				return SITU_WALK_UNSUPPORTED;
			}
			const situ_walk_err asked = load(ctx, SITU_WALK_ASK_HERE, 0u, 0,
			                                 &word);
			if (asked != SITU_WALK_OK) {
				return asked;
			}
			big[depth] = 0;
			stack[depth++] = word;
			continue;
		}

		/* A field of a struct nested into this frame: the placement index,
		 * then the byte offset that struct sits at. Without the base the
		 * read lands at the right offset of the wrong struct (26.184). */
		if (op == OP_FIELD_IN) {
			if (pc + 8u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			int64_t value = 0;
			const uint8_t *arg = image->code + pc;
			const int32_t base = (int32_t)u32_at(arg + 4u);
			const situ_walk_err err = load(ctx, SITU_WALK_ASK_VALUE,
			                               u32_at(arg), base, &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth] = loaded_big(image, u32_at(arg), value);
			stack[depth++] = value;
			pc += 8u;
			continue;
		}

		/* A field of a struct whose own offset is dynamic -- an end record
		 * after a run of unknown length: where the member holding it sits,
		 * asked as `offset(f)` is, then the read `OP_FIELD_IN` makes at
		 * that base (26.1178). */
		if (op == OP_FIELD_AT) {
			if (pc + 12u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			int64_t value_at = 0;
			int64_t value = 0;
			const uint8_t *arg = image->code + pc;
			situ_walk_err err = load(ctx, SITU_WALK_ASK_OFFSET,
			                         u32_at(arg), 0, &value_at);
			if (err != SITU_WALK_OK) {
				return err;
			}
			const int64_t base = value_at + (int32_t)u32_at(arg + 8u);
			if (base < INT32_MIN || base > INT32_MAX) {
				return SITU_WALK_BOUNDS;
			}
			err = load(ctx, SITU_WALK_ASK_VALUE, u32_at(arg + 4u),
			           (int32_t)base, &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth] = loaded_big(image, u32_at(arg + 4u), value);
			stack[depth++] = value;
			pc += 12u;
			continue;
		}

		if (op == OP_OFFSET_IN || op == OP_FIELD_FROM) {
			if (pc + 4u > image->code_len || depth == 0u) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			const uint32_t index = u32_at(image->code + pc);
			const int64_t  base  = stack[depth - 1u];
			int64_t        value = 0;

			if (base < 0 || base > INT32_MAX) {
				return SITU_WALK_BOUNDS;
			}
			const situ_walk_err err = load(ctx, op == OP_OFFSET_IN
			                                    ? SITU_WALK_ASK_OFFSET_IN
			                                    : SITU_WALK_ASK_VALUE_IN,
			                               index, (int32_t)base, &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth - 1u] = op == OP_FIELD_FROM
			                  && loaded_big(image, index, value);
			stack[depth - 1u] = value;
			pc += 4u;
			continue;
		}

		/* One element of a run (26.1895): where it is, then its field as
		 * `OP_FIELD_FROM` reads one, or its value where it is a number.
		 * With `_IN`, of a run in the struct whose start is on the stack
		 * above the index (26.1939). */
		if (op == OP_ELEMENT || op == OP_ELEMENT_IN) {
			const int below = op == OP_ELEMENT_IN;

			if (pc + 12u > image->code_len || depth == 0u
			    || (below && --depth == 0u)) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			const uint8_t *arg   = image->code + pc;
			const uint32_t run   = u32_at(arg);
			const uint32_t field = u32_at(arg + 4u);
			const int64_t  which = stack[depth - 1u];
			int64_t        value = below ? stack[depth] : 0;
			situ_walk_err  err   = SITU_WALK_OK;

			if (big[depth - 1u] || which < 0 || which > INT32_MAX) {
				value = 0;
			} else if (field == SITU_WALK_NONE) {
				err = load(ctx, below ? SITU_WALK_ASK_ELEMENT_VALUE_IN
				                      : SITU_WALK_ASK_ELEMENT_VALUE, run,
				           (int32_t)which, &value);
			} else {
				int64_t start = value;

				value = 0;
				err = load(ctx, below ? SITU_WALK_ASK_ELEMENT_AT_IN
				                      : SITU_WALK_ASK_ELEMENT_AT, run,
				           (int32_t)which, &start);
				if (err == SITU_WALK_OK && start >= 0) {
					start += u32_at(arg + 8u);
					if (start > INT32_MAX) {
						return SITU_WALK_BOUNDS;
					}
					err = load(ctx, SITU_WALK_ASK_VALUE_IN, field,
					           (int32_t)start, &value);
				}
			}
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth - 1u] = loaded_big(image, field == SITU_WALK_NONE
			                                    ? run : field, value);
			stack[depth - 1u] = value;
			pc += 12u;
			continue;
		}

		/* `size(f)`, `offset(f)` and `count(f)`: section 10's builtins
		 * over another member, each an index and each answered by the
		 * same callback that reads a field. They were refused by name
		 * here for as long as this walker has existed, and `size` alone
		 * accounted for six of the corpus structs it could not answer --
		 * `edges`' coded, split, marked, scrambled and unverified
		 * regions, every one of which sizes something by another
		 * member. */
		if (op == OP_SIZE || op == OP_OFFSET || op == OP_COUNT
		    || op == OP_SUM) {
			if (pc + 4u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			int64_t value = 0;
			situ_walk_ask what = SITU_WALK_ASK_COUNT;

			if (op == OP_SIZE) {
				what = SITU_WALK_ASK_SIZE;
			} else if (op == OP_OFFSET) {
				what = SITU_WALK_ASK_OFFSET;
			} else if (op == OP_SUM) {
				what = SITU_WALK_ASK_SUM;
			}
			const situ_walk_err err = load(ctx, what,
			                               u32_at(image->code + pc), 0,
			                               &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth] = 0;
			stack[depth++] = value;
			pc += 4u;
			continue;
		}

		if (op == OP_TALLY) {
			if (pc + 8u > image->code_len || depth == 0u) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			const uint32_t body  = u32_at(image->code + pc + 4u);
			int64_t        value = (big[depth - 1u] & SLOT_BIG)
			                     ? INT64_MAX
			                                       : stack[depth - 1u];

			/* Each element's program ends before this one starts, so no
			 * program reaches itself. */
			if (body >= at || body > (uint32_t)INT32_MAX) {
				return SITU_WALK_MALFORMED;
			}
			const situ_walk_err err = load(ctx, SITU_WALK_ASK_TALLY,
			                               u32_at(image->code + pc),
			                               (int32_t)body, &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth - 1u]   = 0;
			stack[depth - 1u] = value;
			pc += 8u;
			continue;
		}

		if (op == OP_MATCHES) {
			if (pc + 8u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			const uint32_t grammar = u32_at(image->code + pc + 4u);
			int64_t        value   = 0;

			if (grammar > (uint32_t)INT32_MAX) {
				return SITU_WALK_MALFORMED;
			}
			const situ_walk_err err = load(ctx, SITU_WALK_ASK_MATCHES,
			                               u32_at(image->code + pc),
			                               (int32_t)grammar, &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth] = 0;
			stack[depth++] = value;
			pc += 8u;
			continue;
		}

		if (op == OP_LET || op == OP_RULE) {
			if (pc + 4u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			int64_t value = 0;
			const situ_walk_err err = load(ctx, op == OP_LET
			                                    ? SITU_WALK_ASK_LET
			                                    : SITU_WALK_ASK_RULE,
			                               u32_at(image->code + pc), 0,
			                               &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			/* An arm's `u64` a `when` reads may be past INT64_MAX, and a
			 * `base` of 1 asks (26.1551). So may a `let`'s (26.2027). */
			int64_t large = 0;

			if (value < 0
			    && load(ctx, op == OP_LET ? SITU_WALK_ASK_LET
			                              : SITU_WALK_ASK_RULE,
			            u32_at(image->code + pc), 1, &large)
			       != SITU_WALK_OK) {
				large = 0;
			}
			big[depth] = large != 0;
			stack[depth++] = value;
			pc += 4u;
			continue;
		}

		if (op == OP_SPELLS) {
			if (pc + 6u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			const uint32_t index = u32_at(image->code + pc);
			const uint32_t width = image->code[pc + 5u];
			if ((uint64_t)pc + 6u + width > image->code_len) {
				return SITU_WALK_MALFORMED;
			}
			int64_t value = 0;
			const situ_walk_err err = load(ctx, SITU_WALK_ASK_SPELLS, index,
			                               (int32_t)(pc + 4u), &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			big[depth] = 0;
			stack[depth++] = value;
			pc += 6u + width;
			continue;
		}

		/* `arg_field`: a parameter byte, then a placement index -- which
		 * message of a relation to read the field from. The CALLBACK holds
		 * the two messages, so this asks it by parameter, and a callback
		 * that holds one refuses: `ctx_load` does, which is what keeps a
		 * relation program out of an ordinary walk. Refused here by name
		 * until `situ_walk_relate` existed (26.755). */
		if (op == OP_ARG_FIELD) {
			if (pc + 5u > image->code_len || depth >= STACK_DEPTH) {
				return SITU_WALK_MALFORMED;
			}
			if (load == NULL) {
				return SITU_WALK_UNSUPPORTED;
			}
			const uint8_t arg = image->code[pc];
			int64_t value = 0;

			if (arg > 1u) {
				return SITU_WALK_MALFORMED;	/* a relation has two */
			}
			const situ_walk_err err = load(ctx,
			                               arg == 0u
			                               ? SITU_WALK_ASK_ARG_REQUEST
			                               : SITU_WALK_ASK_ARG_RESPONSE,
			                               u32_at(image->code + pc + 1u),
			                               0, &value);
			if (err != SITU_WALK_OK) {
				return err;
			}
			/* Bits that read negative may be a large unsigned number,
			 * which only whoever loaded them knows (26.1549). */
			int64_t large = 0;

			if (value < 0
			    && load(ctx, SITU_WALK_ASK_ARG_PAST,
			            u32_at(image->code + pc + 1u), (int32_t)arg,
			            &large) != SITU_WALK_OK) {
				large = 0;
			}
			big[depth] = large != 0;
			stack[depth++] = value;
			pc += 5u;
			continue;
		}

		if (op == 0x1au || op == 0x1bu) {		/* NEG, NOT */
			if (depth < 1u) {
				return SITU_WALK_MALFORMED;
			}
			const uint64_t bits = (big[depth - 1u] & SLOT_OVER) != 0
			                    ? low[depth - 1u]
			                    : (uint64_t)stack[depth - 1u];
			if (!wrapping && (big[depth - 1u] != 0
			                  || stack[depth - 1u] == INT64_MIN)) {
				/* Of a value past INT64_MAX, one below INT64_MIN. */
				const int under = stack[depth - 1u] == INT64_MIN
				                  && (big[depth - 1u] & SLOT_BIG) == 0;

				low[depth - 1u]   = (op == 0x1au) ? 0u - bits : ~bits;
				stack[depth - 1u] = under ? INT64_MAX : INT64_MIN;
				big[depth - 1u]   = SLOT_OVER;
				continue;
			}
			big[depth - 1u] = 0;
			if (wrapping) {
				stack[depth - 1u] = (int64_t)((op == 0x1au) ? 0u - bits
				                                            : ~bits);
				continue;
			}
			stack[depth - 1u] = (op == 0x1au) ? -stack[depth - 1u]
			                                  : ~stack[depth - 1u];
			continue;
		}

		/* One number of a table, and 0 past its last: so many bytes each,
		 * how many, and those (26.2038). An index past 63 bits is past
		 * every table, whichever way the slot says so. */
		if (op == OP_LOOKUP) {
			if (depth < 1u || pc + 3u > image->code_len) {
				return SITU_WALK_MALFORMED;
			}
			const uint32_t each  = image->code[pc];
			const uint32_t count = (uint32_t)image->code[pc + 1u]
			                     | (uint32_t)image->code[pc + 2u] << 8;
			const uint8_t *table = image->code + pc + 3u;
			const int64_t  index = stack[depth - 1u];
			uint32_t       found = 0;

			if (each > 4u
			    || (uint64_t)pc + 3u + (uint64_t)each * count
			       > image->code_len) {
				return SITU_WALK_MALFORMED;
			}
			if (big[depth - 1u] == 0 && index >= 0
			    && index < (int64_t)count) {
				for (uint32_t i = each; i != 0u; i--) {
					found = found << 8
					      | table[(uint32_t)index * each + i - 1u];
				}
			}
			big[depth - 1u]   = 0;
			stack[depth - 1u] = (int64_t)found;
			pc += 3u + each * count;
			continue;
		}

		if (op == 0x33u) {				/* POPCOUNT */
			if (depth < 1u) {
				return SITU_WALK_MALFORMED;
			}
			big[depth - 1u] = 0;
			uint64_t bits = (uint64_t)stack[depth - 1u];
			int64_t  set  = 0;

			for (; bits != 0u; bits &= bits - 1u) {
				set++;
			}
			stack[depth - 1u] = set;
			continue;
		}

		if (depth < 2u) {
			return SITU_WALK_MALFORMED;
		}
		const int     right_held = big[--depth];
		const int     right_big  = right_held & SLOT_BIG;
		const int64_t right      = stack[depth];
		const int     left_held  = big[depth - 1u];
		const int     left_big   = left_held & SLOT_BIG;
		const int64_t left       = stack[depth - 1u];

		/* A named value's arithmetic, on the bits as the four backends'
		 * getters compute it (26.1059). */
		if (wrapping) {
			const uint64_t a = (uint64_t)left;
			const uint64_t b = (uint64_t)right;
			uint64_t       r = 0u;

			switch (op) {
			case 0x10u: r = a + b; break;
			case 0x11u: r = a - b; break;
			case 0x12u: r = a * b; break;
			case 0x13u: r = b == 0u ? 0u : a / b; break;
			case 0x14u: r = b == 0u ? 0u : a % b; break;
			case 0x15u: r = a & b; break;
			case 0x16u: r = a | b; break;
			case 0x17u: r = a ^ b; break;
			case 0x18u: r = b < 64u ? a << b : 0u; break;
			case 0x19u: r = b < 64u ? a >> b : 0u; break;
			/* 1 or 0 over the bits, unsigned (26.1079); a signed order
			 * arrives with both sign bits flipped (26.1431). Missing, so
			 * a `let` that compares was UNSUPPORTED here. */
			case 0x20u: r = a == b; break;
			case 0x21u: r = a != b; break;
			case 0x22u: r = a <  b; break;
			case 0x23u: r = a <= b; break;
			case 0x24u: r = a >  b; break;
			case 0x25u: r = a >= b; break;
			default:
				return SITU_WALK_UNSUPPORTED;
			}
			stack[depth - 1u] = (int64_t)r;
			big[depth - 1u]   = 0;
			continue;
		}

		/* Exactly, as walk.py's integers: an UNSIGNED value past INT64_MAX
		 * is itself here, and no operation wraps (26.1179). Division
		 * truncates as C's does, which is what this walker has always
		 * answered. */
		const exact_value a = exact_of(left, left_big);
		const exact_value b = exact_of(right, right_big);
		const uint64_t    x = (left_held & SLOT_OVER) != 0
		                    ? low[depth - 1u] : (uint64_t)left;
		const uint64_t    y = (right_held & SLOT_OVER) != 0
		                    ? low[depth] : (uint64_t)right;
		const int         over = ((left_held | right_held) & SLOT_OVER) != 0;
		exact_value       r = { 0, 0u };
		int               truth = -1;
		/* The low 64 bits of what `op` comes to, where it has any: set
		 * apart from `r`, which stops at the most a slot holds. */
		uint64_t          bits_of = 0u;
		int               has_low = 0;

		switch (op) {
		case 0x10u:
			r = exact_add(a, b);
			bits_of = x + y;
			has_low = 1;
			break;
		case 0x11u: {
			exact_value minus = b;

			minus.neg = (b.mag != 0u) && !b.neg;
			r = exact_add(a, minus);
			bits_of = x - y;
			has_low = 1;
			break;
		}
		case 0x12u:
			r.neg = (a.neg != b.neg) && a.mag != 0u && b.mag != 0u;
			r.mag = (b.mag != 0u && a.mag > UINT64_MAX / b.mag)
			      ? UINT64_MAX : a.mag * b.mag;
			bits_of = x * y;
			has_low = 1;
			break;
		case 0x13u:
		case 0x14u:
			/* Division by zero is 0, as the four readers divide (26.1581,
			 * 26.1675): a constraint rules the divisor out only of a
			 * validated message, and `validate` refuses one that breaks
			 * it. A length of 0 reads nothing, so nothing overruns. */
			if (b.mag == 0u) {
				break;
			}
			if (op == 0x13u) {
				r.neg = (a.neg != b.neg);
				r.mag = a.mag / b.mag;
			} else if (over && !a.neg && (right_held & SLOT_OVER) == 0
			           && (b.mag & (b.mag - 1u)) == 0u) {
				r.mag = x & (b.mag - 1u);	/* a mask, spelled `%` */
			} else {
				r.neg = a.neg;
				r.mag = a.mag % b.mag;
			}
			if (r.mag == 0u) {
				r.neg = 0;
			}
			break;
		case 0x15u:
		case 0x16u:
		case 0x17u: {
			/* On the 64 bits, as before; read back unsigned where either
			 * side was an unsigned value past INT64_MAX. */
			const uint64_t z = op == 0x15u ? (x & y)
			                 : op == 0x16u ? (x | y) : (x ^ y);

			/* A mask of what is past a slot, which fits one. */
			if (over && op == 0x15u
			    && ((right_held == 0 && right >= 0)
			        || (left_held == 0 && left >= 0))) {
				r.mag = z;
				break;
			}
			r = exact_of((int64_t)z, (left_big || right_big)
			                         && z > (uint64_t)INT64_MAX);
			bits_of = z;
			has_low = 1;
			break;
		}
		case 0x18u:
			if (b.neg || b.mag >= 64u) {
				r.neg = 0;
				r.mag = 0u;
				break;
			}
			r.neg = a.neg;
			r.mag = (a.mag > (UINT64_MAX >> b.mag)) ? UINT64_MAX
			      : a.mag << b.mag;
			bits_of = x << b.mag;
			has_low = 1;
			break;
		case 0x19u:
			/* Arithmetic, as Python's and Rust's: a negative value floors
			 * (26.956). */
			if (b.neg || b.mag >= 64u) {
				r.neg = 0;
				r.mag = 0u;
				break;
			}
			r.neg = a.neg;
			r.mag = a.neg ? ((a.mag - 1u) >> b.mag) + 1u : a.mag >> b.mag;
			break;
		case 0x20u: truth = exact_cmp(a, b) == 0; break;
		case 0x21u: truth = exact_cmp(a, b) != 0; break;
		case 0x22u: truth = exact_cmp(a, b) <  0; break;
		case 0x23u: truth = exact_cmp(a, b) <= 0; break;
		case 0x24u: truth = exact_cmp(a, b) >  0; break;
		case 0x25u: truth = exact_cmp(a, b) >= 0; break;
		case 0x26u: truth = (a.mag != 0u) && (b.mag != 0u); break;
		case 0x27u: truth = (a.mag != 0u) || (b.mag != 0u); break;
		case 0x30u: r = exact_cmp(a, b) <= 0 ? a : b; break;
		case 0x31u: r = exact_cmp(a, b) >= 0 ? a : b; break;
		case 0x32u: {
			if (b.neg || b.mag == 0u) {
				return SITU_WALK_MALFORMED;
			}
			exact_value up = b;

			up.mag = b.mag - 1u;
			up = exact_add(a, up);
			r.neg = up.neg;
			r.mag = (up.mag / b.mag);
			r.mag = (r.mag > UINT64_MAX / b.mag) ? UINT64_MAX
			      : r.mag * b.mag;
			break;
		}
		default:
			return SITU_WALK_UNSUPPORTED;
		}

		if (truth >= 0) {
			stack[depth - 1u] = truth;
			big[depth - 1u]   = 0;
			continue;
		}
		{
			int     large = 0;
			int64_t bits = exact_slot(r, &large);

			stack[depth - 1u] = bits;
			big[depth - 1u]   = large;
			if (has_low && (over || bits_of != (uint64_t)bits)) {
				big[depth - 1u] |= SLOT_OVER;
				low[depth - 1u]  = bits_of;
			}
			continue;
		}
	}

	return SITU_WALK_MALFORMED;	/* ran off the end without END */
}

/* -- relations (rung 3, 26.95) ----------------------------------------- */

/* Both messages of a pair, each as the walk context `ctx_load` reads. */
typedef struct {
	walk_ctx request;
	walk_ctx response;
} relate_ctx;

/* `walker/report.py`'s `relate` callbacks, in one: a plain field and the
 * builtins read the request, `arg_field` reads the message its parameter
 * names, and `count` answers zero as the Python walk's does. Every read
 * goes through `ctx_load`, so a relation compares exactly the values the
 * rest of this walker reads -- signs, scaling and the lax text number
 * included. */
static situ_walk_err relate_load(void *raw, situ_walk_ask what,
                                 uint32_t index, int32_t base, int64_t *out)
{
	relate_ctx *pair = (relate_ctx *)raw;

	if (what == SITU_WALK_ASK_ARG_REQUEST) {
		return ctx_load(&pair->request, SITU_WALK_ASK_VALUE, index, base,
		                out);
	}
	if (what == SITU_WALK_ASK_ARG_RESPONSE) {
		return ctx_load(&pair->response, SITU_WALK_ASK_VALUE, index, base,
		                out);
	}
	if (what == SITU_WALK_ASK_ARG_PAST) {
		*out = loaded_big(base == 0 ? pair->request.image
		                            : pair->response.image, index, -1);
		return SITU_WALK_OK;
	}
	if (what == SITU_WALK_ASK_COUNT) {
		*out = 0;
		return SITU_WALK_OK;
	}
	return ctx_load(&pair->request, what, index, base, out);
}

situ_walk_err situ_walk_relate(const situ_walk_image *image, uint32_t which,
                               const uint8_t *request, uint32_t request_len,
                               const uint8_t *response, uint32_t response_len,
                               situ_walk_err *verdict)
{
	if (which >= image->relation_count) {
		return SITU_WALK_UNSUPPORTED;
	}
	const uint8_t *row   = image->relations + which * image->relation_stride;
	const uint32_t first = u32_at(row + 12);
	const uint32_t count = u32_at(row + 16);

	if ((uint64_t)first + count > image->relation_must_count) {
		return SITU_WALK_MALFORMED;
	}

	relate_ctx pair = {
		{image, request, request_len, u32_at(row + 4), 0u},
		{image, response, response_len, u32_at(row + 8), 0u},
	};

	*verdict = SITU_WALK_OK;
	for (uint32_t i = 0u; i < count; i++) {
		const uint32_t code_at = u32_at(image->relation_musts
		                                + (first + i)
		                                  * image->relation_must_stride);
		int64_t held = 0;
		const situ_walk_err err = situ_walk_eval(image, code_at,
		                                         relate_load, &pair,
		                                         0, &held);
		if (err != SITU_WALK_OK) {
			return err;
		}
		if (held == 0) {
			*verdict = SITU_WALK_CONSTRAINT;
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_OK;
}


/* -- Checksums (26.1058) ---------------------------------------------------
 *
 * The loop is written here a second time, as `walker/derived.py` writes it,
 * and the polynomial is not: the table and the four numbers are the
 * packer's, derived once for all four backends. Three shapes --
 *
 *	reflected                crc = T[(crc ^ b) & 0xFF] ^ (crc >> 8)
 *	left-aligned register    crc = T[crc ^ b]
 *	otherwise                crc = T[((crc >> (w-8)) ^ b) & 0xFF] ^ (crc << 8)
 */

#define KERNEL_POLYNOMIAL      1u
#define KERNEL_ONES_COMPLEMENT 2u
#define KERNEL_BYTE_SUM        3u
#define KERNEL_FLETCHER        4u

static uint64_t width_mask(uint32_t width)
{
	return width >= 64u ? ~(uint64_t)0 : (((uint64_t)1 << width) - 1u);
}

/* The summed byte at `i` of the prefix then the span, with the tag's own
 * bytes read as `fill`: the hole is measured against the two together, as
 * every backend's `situ_span_byte` measures it (26.1066). */
static uint32_t covered_byte(const uint8_t *ahead, uint32_t ahead_len,
                             const uint8_t *span, uint32_t i, int holed,
                             uint32_t hole_at, uint32_t hole_len,
                             uint32_t fill)
{
	if (holed && i >= hole_at && i - hole_at < hole_len) {
		return fill & 0xFFu;
	}
	return i < ahead_len ? ahead[i] : span[i - ahead_len];
}

situ_walk_err situ_walk_sum(const situ_walk_image *image,
                                const uint8_t *message, uint32_t len,
                                uint32_t shape, uint32_t index,
                                uint32_t *out)
{
	return situ_walk_sum_prefixed(image, message, len, shape, index, NULL,
	                              0u, out);
}

situ_walk_err situ_walk_sum_prefixed(const situ_walk_image *image,
                                     const uint8_t *message, uint32_t len,
                                     uint32_t shape, uint32_t index,
                                     const uint8_t *prefix,
                                     uint32_t prefix_len, uint32_t *out)
{
	if (image == NULL || message == NULL || out == NULL
	                || (prefix == NULL && prefix_len != 0u)) {
		return SITU_WALK_MALFORMED;
	}

	const uint8_t *row = NULL;
	for (uint32_t i = 0u; image->tags != NULL && i < image->tag_count; i++) {
		const uint8_t *at = image->tags + i * image->tag_stride;
		if (u32_at(at) == index) {
			row = at;
			break;
		}
	}
	if (row == NULL) {
		return SITU_WALK_UNSUPPORTED;
	}
	const uint32_t codec  = u32_at(row + 4);
	const uint32_t first  = u32_at(row + 8);
	const uint32_t last   = u32_at(row + 12);
	const uint32_t fill   = image->tag_stride >= 28u ? u32_at(row + 16)
	                                                 : SITU_WALK_NONE;
	/* The flag word: bit 0 a prefix the message does not hold (14.2a), bit
	 * 1 `covers(before)` -- every byte of the message ahead of the tag,
	 * which names no members (26.1050, 26.1062) -- and bit 2 the prefix's
	 * fixed size, in bits 8-31 (26.1066). */
	const uint32_t flags  = image->tag_stride >= 28u ? u32_at(row + 20) : 0u;
	const int      prefixed = (flags & 1u) != 0u;
	/* Bits 3 and 4: `covers(after)` and `covers(message)`, `before`'s twins
	 * (26.1117) -- from the end of this struct, which has a fixed size, to
	 * the message's end, and the whole message. All three name no members
	 * and take their span from the message. */
	const int      after   = (flags & 8u) != 0u;
	const int      whole   = (flags & 16u) != 0u;
	const int      before = (flags & 2u) != 0u || after || whole;

	if (codec == SITU_WALK_NONE
	                || (!before && (first == SITU_WALK_NONE
	                                || last == SITU_WALK_NONE))
	                || image->codecs == NULL || image->codec_stride < 32u
	                || codec >= image->codec_count) {
		return SITU_WALK_UNSUPPORTED;
	}
	const uint8_t *kernel = image->codecs + codec * image->codec_stride;
	const uint32_t family  = u32_at(kernel + 4);
	const uint32_t width   = u32_at(kernel + 8);
	const uint32_t start   = u32_at(kernel + 12);
	const uint32_t xorout  = u32_at(kernel + 16);
	const uint32_t table   = u32_at(kernel + 20);
	const int32_t  shift   = (int32_t)u32_at(kernel + 24);
	const int32_t  reflect = (int32_t)u32_at(kernel + 28);

	if (family != KERNEL_POLYNOMIAL && family != KERNEL_ONES_COMPLEMENT
	                && family != KERNEL_BYTE_SUM
	                && family != KERNEL_FLETCHER) {
		return SITU_WALK_UNSUPPORTED;
	}
	if (width == 0u || width > 32u || shift < 0 || (flags & 0xE0u) != 0u) {
		return SITU_WALK_UNSUPPORTED;
	}
	/* A pseudo-header is summed only when handed over, and only where the
	 * schema fixes its size: a wrong length is BOUNDS, which is what each
	 * backend's `_compute` answers with `PREFIX_BYTES` (26.1066). One
	 * handed to a tag that names none is not this tag's and is ignored. */
	const uint8_t *ahead     = NULL;
	uint32_t       ahead_len = 0u;
	if (prefixed) {
		if (prefix == NULL || (flags & 4u) == 0u || before) {
			return SITU_WALK_UNSUPPORTED;
		}
		if (prefix_len != flags >> 8) {
			return SITU_WALK_BOUNDS;
		}
		ahead     = prefix;
		ahead_len = prefix_len;
	}

	/* Where the covered bytes are, from what the walk places. A `before`
	 * tag's run from the message's first byte to its own: `shape` is
	 * acquired at the message's start, so that is offset 0 here. */
	const uint32_t head = on_the_wire(image, first);
	const uint32_t foot = on_the_wire(image, last);
	uint32_t from = 0u, end_at = 0u, end_bits = 0u, own = 0u, own_bits = 0u;
	situ_walk_err err;
	if (before) {
		if ((err = situ_walk_offset_bits(image, message, len, shape, index,
		                                 &own)) != SITU_WALK_OK
		                || (err = situ_walk_size_bits(image, message, len,
		                                              shape, index,
		                                              &own_bits))
		                != SITU_WALK_OK) {
			return err;
		}
		if ((uint64_t)own / 8u + own_bits / 8u > len) {
			return SITU_WALK_BOUNDS;
		}
		from     = 0u;
		end_at   = own;
		end_bits = 0u;
		if (after || whole) {
			/* The message's end is `len`, as its start is 0. */
			uint32_t extent = 0u;
			if (after && (err = struct_extent(image, message, len, shape,
			                                  0u, &extent)) != SITU_WALK_OK) {
				return err;
			}
			if ((uint64_t)extent > len || (uint64_t)len * 8u > UINT32_MAX) {
				return SITU_WALK_BOUNDS;
			}
			from   = after ? extent * 8u : 0u;
			end_at = len * 8u;
		}
	} else if ((err = situ_walk_offset_bits(image, message, len, shape, head, &from))
	                != SITU_WALK_OK
	                || (err = situ_walk_offset_bits(image, message, len, shape,
	                                                foot, &end_at))
	                != SITU_WALK_OK
	                || (err = situ_walk_size_bits(image, message, len, shape,
	                                              foot, &end_bits))
	                != SITU_WALK_OK
	                || (err = situ_walk_offset_bits(image, message, len, shape,
	                                                index, &own))
	                != SITU_WALK_OK
	                || (err = situ_walk_size_bits(image, message, len, shape,
	                                              index, &own_bits))
	                != SITU_WALK_OK) {
		return err;
	}
	situ_walk_placement closing;
	if (end_bits != 0u && situ_walk_placement_at(image, foot, &closing)
	                      == SITU_WALK_OK) {
		end_bits = spanned(image, foot, &closing, end_bits);
	}
	const uint64_t lo   = from / 8u;
	const uint64_t stop = (uint64_t)end_at + end_bits;
	/* A half-byte ending on a byte is in the sum (26.1419). */
	const uint64_t hi   = stop % 8u == 0u ? stop / 8u
	                    : (uint64_t)(end_at / 8u) + end_bits / 8u;
	const uint64_t mine = own / 8u;
	const uint64_t wide = own_bits / 8u;
	if (hi < lo || hi > len) {
		return SITU_WALK_BOUNDS;
	}
	/* Every declared length in the span has to fit, as each backend's
	 * `_covered` asks (26.1058): TCP's options can run past the frame while
	 * the `remaining` payload after them is placed back inside it, so the
	 * last member's end is not the question. A member this walk cannot
	 * place is skipped; the span's end above covers what follows it. So is
	 * an OWN member after the span's last own one -- `last`, or the region
	 * holding it: `first..last` are placement indices, a region's members
	 * are numbered after the struct's own, and the range ran through
	 * packet's own `tag`, missing from a frame that ends where the sealed
	 * body does (26.1140). */
	const uint32_t tail = own_tail(image, shape, last);
	uint32_t own_first = 0u, own_count = 0u;
	if (situ_walk_members(image, shape, &own_first, &own_count)
	                != SITU_WALK_OK) {
		own_count = 0u;
	}
	for (uint32_t i = first; !before && i <= last; i++) {
		uint32_t at_bits = 0u, wide_bits = 0u;
		if (i >= own_first && i - own_first < own_count && i > tail) {
			continue;
		}
		if (!of_the_struct(image, shape, i)) {
			continue;		/* another struct's (26.1678) */
		}
		/* What a codec's region holds is measured by the region, as the
		 * span is: behind a nested struct of no one size a member was
		 * placed by that struct's ciphertext, past the frame (26.1831). */
		if (on_the_wire(image, i) != i) {
			continue;
		}
		if (situ_walk_offset_bits(image, message, len, shape, i, &at_bits)
		                != SITU_WALK_OK
		                || situ_walk_size_bits(image, message, len, shape, i,
		                                       &wide_bits) != SITU_WALK_OK) {
			continue;
		}
		if (((uint64_t)at_bits + wide_bits + 7u) / 8u > len) {
			return SITU_WALK_BOUNDS;
		}
		/* A counted run of records measures as far as its walk reached, so
		 * one whose element the frame cuts ends inside it and was summed;
		 * `validate` asks the run this, as `walk.py` does here (26.1716). */
		{
			int fits = 1;

			if (counted_run_fits(image, message, len, shape, i, 0u, &fits)
			                == SITU_WALK_OK && !fits) {
				return SITU_WALK_BOUNDS;
			}
		}
		/* Nor is a varint cut short one, or a `minimal` one spelled longer
		 * than it needs, as `walk.py` has it here (26.1999). */
		if (varint_rules(image, i) != NULL) {
			situ_walk_placement number;
			uint32_t            used    = 0u;
			uint64_t            value   = 0u;
			int                 spelled = 1;

			if (situ_walk_placement_at(image, i, &number) == SITU_WALK_OK
			                && number.array_count == SITU_WALK_NONE
			                && number.size_code == SITU_WALK_NONE
			                && situ_walk_varint(image, message, len, i,
			                                    at_bits / 8u, &used, &value)
			                   == SITU_WALK_BOUNDS) {
				return SITU_WALK_BOUNDS;
			}
			if (varint_spelled(image, message, len, shape, i, 0u, &spelled)
			                == SITU_WALK_OK && !spelled) {
				return SITU_WALK_CONSTRAINT;
			}
		}
		/* A nested struct shorter than any of its type is no view, and each
		 * backend's `_covered` asks for the view (26.1071): the floor the
		 * row's fifth word carries (26.577, 26.1466) -- not where the
		 * struct takes arguments, whose minimum is no floor. */
		{
			situ_walk_placement nested_member;
			uint32_t            params = 0u;

			if (situ_walk_placement_at(image, i, &nested_member) == SITU_WALK_OK
			                && nested_member.kind == 0u
			                && nested_member.type_struct != SITU_WALK_NONE
			                && nested_member.type_struct < image->struct_count
			                && nested_member.array_count == SITU_WALK_NONE
			                && nested_member.size_code == SITU_WALK_NONE
			                && nested_member.repeat_code == SITU_WALK_NONE
			                && delimiter_rules(image, i) == NULL
			                && image->struct_stride >= 20u
			                && parameters_of(image, nested_member.type_struct,
			                                 SITU_WALK_NONE, &params, NULL)
			                   == SITU_WALK_OK
			                && params == 0u) {
				const uint8_t *inner = image->structs
				                       + nested_member.type_struct * image->struct_stride;
				const uint32_t floor = u32_at(inner + 16);

				if (floor != SITU_WALK_NONE && wide_bits < floor) {
					return SITU_WALK_BOUNDS;
				}
			}
		}
		situ_walk_placement within;
		if (situ_walk_placement_at(image, i, &within) == SITU_WALK_OK
		                && within_pin(image, message, len, shape, i, 0u,
		                              &within) == SITU_WALK_BOUNDS) {
			return SITU_WALK_BOUNDS;
		}
	}
	const uint32_t span = (uint32_t)(hi - lo);
	const int      inside = mine >= lo && mine + wide <= hi;

	/* A tag that covers its own bytes is summed with them read as its
	 * `[self_as]`; one whose schema says nothing about them cannot be. */
	if (inside && fill == SITU_WALK_NONE) {
		return SITU_WALK_UNSUPPORTED;
	}
	if ((uint64_t)span + ahead_len > UINT32_MAX) {
		return SITU_WALK_BOUNDS;
	}
	const int      holed    = inside;
	const uint32_t hole_at  = inside ? (uint32_t)(mine - lo) + ahead_len
	                                 : 0u;
	const uint32_t hole_len = inside ? (uint32_t)wide : 0u;
	const uint8_t *bytes    = message + lo;
	const uint64_t mask     = width_mask(width);
	const uint32_t total_len = span + ahead_len;

	if (family == KERNEL_POLYNOMIAL) {
		if (image->kernel_tables == NULL || table == SITU_WALK_NONE
		                || table >= image->kernel_table_count) {
			return SITU_WALK_UNSUPPORTED;
		}
		const uint8_t *words = image->kernel_tables
		                       + table * image->kernel_table_stride;
		const uint64_t reg = shift != 0 ? 0xFFu : mask;
		uint64_t       crc = start;
		for (uint32_t i = 0u; i < total_len; i++) {
			const uint32_t b = covered_byte(ahead, ahead_len, bytes, i,
			                                holed, hole_at, hole_len,
			                                fill);
			if (reflect != 0) {
				crc = (u32_at(words + 4u * ((crc ^ b) & 0xFFu))
				       ^ (crc >> 8)) & reg;
			} else if (shift != 0) {
				crc = u32_at(words + 4u * ((crc ^ b) & 0xFFu));
			} else if (width >= 8u) {
				crc = (u32_at(words + 4u * (((crc >> (width - 8u)) ^ b)
				                            & 0xFFu))
				       ^ (crc << 8)) & reg;
			} else {
				return SITU_WALK_UNSUPPORTED;
			}
		}
		const uint64_t held = shift != 0 ? crc >> (uint32_t)shift : crc;
		*out = (uint32_t)((held ^ xorout) & mask);
		return SITU_WALK_OK;
	}

	if (family == KERNEL_BYTE_SUM) {
		uint64_t total = 0u;
		for (uint32_t i = 0u; i < total_len; i++) {
			total += covered_byte(ahead, ahead_len, bytes, i, holed,
			                      hole_at, hole_len, fill);
		}
		*out = (uint32_t)((reflect != 0 ? (uint64_t)0 - total : total)
		                  & mask);
		return SITU_WALK_OK;
	}

	/* Two sums, the second of the first; `xorout` is their modulus and
	 * `start` where the first begins (26.2067). */
	if (family == KERNEL_FLETCHER) {
		uint64_t one = start;
		uint64_t two = 0u;
		if (xorout == 0u) {
			return SITU_WALK_UNSUPPORTED;
		}
		for (uint32_t i = 0u; i < total_len; i++) {
			one = (one + covered_byte(ahead, ahead_len, bytes, i, holed,
			                          hole_at, hole_len, fill)) % xorout;
			two = (two + one) % xorout;
		}
		*out = (uint32_t)((two << width / 2u | one) & mask);
		return SITU_WALK_OK;
	}

	/* RFC 1071: 16-bit words, an odd last byte the high half of one, the
	 * end-around carry, then `xorout`; `reflect` is `zero_means_none`. */
	if (width != 16u) {
		return SITU_WALK_UNSUPPORTED;
	}
	uint64_t total = 0u;
	for (uint32_t i = 0u; i < total_len; i += 2u) {
		const uint32_t high = covered_byte(ahead, ahead_len, bytes, i,
		                                   holed, hole_at, hole_len, fill);
		const uint32_t low  = i + 1u < total_len
		                      ? covered_byte(ahead, ahead_len, bytes, i + 1u,
		                                     holed, hole_at, hole_len, fill)
		                      : 0u;
		total += (uint64_t)(high << 8 | low);
	}
	while (total >> 16) {
		total = (total & 0xFFFFu) + (total >> 16);
	}
	total = (total ^ xorout) & 0xFFFFu;
	*out = (reflect != 0 && total == 0u) ? 0xFFFFu : (uint32_t)total;
	return SITU_WALK_OK;
}


/* -- Named values (26.1059) ------------------------------------------------ */

situ_walk_err situ_walk_let_count(const situ_walk_image *image,
                                  uint32_t shape, uint32_t *count)
{
	if (image == NULL || count == NULL) {
		return SITU_WALK_MALFORMED;
	}
	uint32_t n = 0u;
	for (uint32_t i = 0u; image->lets != NULL && i < image->let_count; i++) {
		if (u32_at(image->lets + i * image->let_stride + 4u) == shape) {
			n++;
		}
	}
	*count = n;
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_let(const situ_walk_image *image,
                            const uint8_t *message, uint32_t len,
                            uint32_t shape, uint32_t which, int64_t *out,
                            int *is_signed)
{
	if (image == NULL || message == NULL || out == NULL) {
		return SITU_WALK_MALFORMED;
	}
	const uint8_t *row = NULL;
	uint32_t       seen = 0u;
	for (uint32_t i = 0u; image->lets != NULL && i < image->let_count; i++) {
		const uint8_t *at = image->lets + i * image->let_stride;
		if (u32_at(at + 4u) != shape) {
			continue;
		}
		if (seen == which) {
			row = at;
			break;
		}
		seen++;
	}
	if (row == NULL) {
		return SITU_WALK_UNSUPPORTED;
	}
	const uint32_t bits   = row[12];
	const int      signed_ = row[13] != 0u;
	if (bits == 0u || bits > 64u) {
		return SITU_WALK_MALFORMED;
	}

	walk_ctx      ctx  = {image, message, len, shape, 0u};
	int64_t       held = 0;
	situ_walk_err err  = situ_walk_eval(image, u32_at(row + 8u), ctx_load,
	                                    &ctx, (int64_t)len, &held);
	if (err != SITU_WALK_OK) {
		return err;
	}

	/* Held to the declared width, and read back signed where the `let`
	 * is -- the getter's own type. */
	uint64_t value = (uint64_t)held;
	if (bits < 64u) {
		value &= ((uint64_t)1 << bits) - 1u;
		if (signed_ && (value >> (bits - 1u)) != 0u) {
			value |= ~(((uint64_t)1 << bits) - 1u);
		}
	}
	*out = (int64_t)value;
	if (is_signed != NULL) {
		*is_signed = signed_;
	}
	return SITU_WALK_OK;
}


/* -- a registry (0070) ----------------------------------------------------- */

/* The string at `id` in the registry's pool, NUL-ended inside it, or NULL. */
static const char *pooled(const situ_walk_image *image, uint32_t id)
{
	const uint8_t *pool = image->registry_strings != NULL
	                      ? image->registry_strings : image->strings;
	const uint32_t size = image->registry_strings != NULL
	                      ? image->registry_strings_len : image->strings_len;
	if (pool == NULL || id >= size) {
		return NULL;
	}
	for (uint32_t i = id; i < size; i++) {
		if (pool[i] == 0u) {
			return (const char *)pool + id;
		}
	}
	return NULL;
}

situ_walk_err situ_walk_registry_attach(situ_walk_image *image,
                                        const uint8_t *rows, uint32_t len)
{
	situ_walk_image written;
	if (image == NULL || rows == NULL) {
		return SITU_WALK_MALFORMED;
	}
	situ_walk_err err = read_sections(&written, rows, len);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (written.registry != NULL && written.strings == NULL) {
		return SITU_WALK_MALFORMED;	/* rows with nothing to spell keys in */
	}
	image->registry             = written.registry;
	image->registry_count       = written.registry_count;
	image->registry_stride      = written.registry_stride;
	image->registry_words       = written.registry_words;
	image->registry_word_count  = written.registry_word_count;
	image->registry_word_stride = written.registry_word_stride;
	image->registry_strings     = written.strings;
	image->registry_strings_len = written.strings_len;
	return SITU_WALK_OK;
}

/* The walker reaches for no libc, so the three comparisons a key needs are
 * written out: a string's length, two strings equal, and a prefix. */
static uint32_t pooled_len(const char *text)
{
	uint32_t n = 0u;
	while (text[n] != '\0') {
		n++;
	}
	return n;
}

static int same_bytes(const uint8_t *a, const uint8_t *b, uint32_t n)
{
	for (uint32_t i = 0u; i < n; i++) {
		if (a[i] != b[i]) {
			return 0;
		}
	}
	return 1;
}

uint32_t situ_walk_registry_count(const situ_walk_image *image)
{
	return image != NULL && image->registry != NULL ? image->registry_count
	                                                : 0u;
}

situ_walk_err situ_walk_registry_find(const situ_walk_image *image,
                                      const char *registry,
                                      const uint8_t *key, uint32_t len,
                                      uint32_t *row)
{
	if (image == NULL || key == NULL || row == NULL) {
		return SITU_WALK_MALFORMED;
	}
	for (uint32_t i = 0u; i < situ_walk_registry_count(image); i++) {
		const uint8_t *at   = image->registry + i * image->registry_stride;
		const char    *held = pooled(image, u32_at(at + 4u));
		if (held == NULL) {
			return SITU_WALK_MALFORMED;
		}
		if (registry != NULL) {
			const char *owner = pooled(image, u32_at(at));
			const uint32_t wanted = pooled_len(registry);
			if (owner == NULL || pooled_len(owner) != wanted
			    || !same_bytes((const uint8_t *)owner,
			                   (const uint8_t *)registry, wanted)) {
				continue;
			}
		}
		const uint32_t width = pooled_len(held);
		if (at[12] == 0u) {
			if (width == len && same_bytes(key, (const uint8_t *)held, len)) {
				*row = i;
				return SITU_WALK_OK;
			}
			continue;
		}
		if (len <= width || !same_bytes(key, (const uint8_t *)held, width)) {
			continue;
		}
		uint32_t c = width;
		for (; c < len; c++) {
			if (!((key[c] >= 'a' && key[c] <= 'z')
			      || (key[c] >= '0' && key[c] <= '9'))) {
				break;
			}
		}
		if (c == len) {
			*row = i;
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_UNSUPPORTED;
}

/* The cell walked as a message of its type: its verdict, and its value
 * where the row names one (`*has` set). */
static situ_walk_err registry_cell(const situ_walk_image *image,
                                   const uint8_t *at, const uint8_t *cell,
                                   uint32_t len, situ_walk_err *verdict,
                                   int64_t *value, int *has)
{
	const uint32_t shape = u32_at(at + 8u);
	*has   = 0;
	*value = 0;
	if (shape >= image->struct_count) {
		return SITU_WALK_MALFORMED;
	}
	const uint32_t size = u32_at(image->structs
	                             + (size_t)shape * image->struct_stride + 8u);
	if (size != SITU_WALK_NONE && (uint64_t)len * 8u != size) {
		*verdict = SITU_WALK_BOUNDS;
		return SITU_WALK_OK;
	}
	static const uint8_t none = 0u;
	const uint8_t *bytes = cell != NULL ? cell : &none;
	situ_walk_err err = situ_walk_validate(image, bytes, len, shape, verdict);
	if (err != SITU_WALK_OK || *verdict != SITU_WALK_OK) {
		return err;
	}
	const uint8_t  kind  = at[14];
	const uint32_t index = u32_at(at + 16u);
	if (kind == 1u) {
		if (image->lets == NULL || index >= image->let_count) {
			return SITU_WALK_MALFORMED;
		}
		const uint8_t *let  = image->lets + (size_t)index * image->let_stride;
		const uint32_t bits = let[12];
		walk_ctx       ctx  = {image, bytes, len, shape, 0u};
		int64_t        held = 0;
		if (bits == 0u || bits > 64u) {
			return SITU_WALK_MALFORMED;
		}
		err = situ_walk_eval(image, u32_at(let + 8u), ctx_load, &ctx,
		                     (int64_t)len, &held);
		if (err != SITU_WALK_OK) {
			return err;
		}
		uint64_t v = (uint64_t)held;
		if (bits < 64u) {
			v &= ((uint64_t)1 << bits) - 1u;
			if (let[13] != 0u && (v >> (bits - 1u)) != 0u) {
				v |= ~(((uint64_t)1 << bits) - 1u);
			}
		}
		*value = (int64_t)v;
		*has   = 1;
	} else if (kind == 2u) {
		walk_ctx ctx = {image, bytes, len, shape, 0u};
		err = ctx_load(&ctx, SITU_WALK_ASK_VALUE, index, 0, value);
		if (err != SITU_WALK_OK) {
			return err;
		}
		*has = 1;
	}
	return SITU_WALK_OK;
}

static const uint8_t *registry_row(const situ_walk_image *image, uint32_t row)
{
	return row < situ_walk_registry_count(image)
	       ? image->registry + (size_t)row * image->registry_stride : NULL;
}

situ_walk_err situ_walk_registry_check(const situ_walk_image *image,
                                       uint32_t row,
                                       const uint8_t *cell, uint32_t len,
                                       situ_walk_err *verdict)
{
	const uint8_t *at = image != NULL ? registry_row(image, row) : NULL;
	int64_t        value = 0;
	int            has   = 0;
	if (at == NULL || verdict == NULL) {
		return SITU_WALK_MALFORMED;
	}
	const uint32_t smallest = u32_at(at + 36u), largest = u32_at(at + 40u);
	if (len < smallest || (largest != SITU_WALK_NONE && len > largest)) {
		*verdict = SITU_WALK_CONSTRAINT;
		return SITU_WALK_OK;
	}
	situ_walk_err err = registry_cell(image, at, cell, len, verdict,
	                                  &value, &has);
	if (err != SITU_WALK_OK || *verdict != SITU_WALK_OK || !has) {
		return err;
	}
	const uint8_t bounded = at[15];
	if (((bounded & 1u) != 0u && value < i64_at(at + 20u))
	    || ((bounded & 2u) != 0u && value > i64_at(at + 28u))) {
		*verdict = SITU_WALK_CONSTRAINT;
	}
	return SITU_WALK_OK;
}

situ_walk_err situ_walk_registry_value(const situ_walk_image *image,
                                       uint32_t row,
                                       const uint8_t *cell, uint32_t len,
                                       int64_t *out)
{
	situ_walk_err verdict = SITU_WALK_OK;
	int           has     = 0;
	if (out == NULL) {
		return SITU_WALK_MALFORMED;
	}
	situ_walk_err err = situ_walk_registry_check(image, row, cell, len,
	                                             &verdict);
	if (err != SITU_WALK_OK) {
		return err;
	}
	if (verdict != SITU_WALK_OK) {
		return SITU_WALK_CONSTRAINT;
	}
	err = registry_cell(image, registry_row(image, row), cell, len,
	                    &verdict, out, &has);
	if (err != SITU_WALK_OK) {
		return err;
	}
	return has ? SITU_WALK_OK : SITU_WALK_CONSTRAINT;
}

int situ_walk_registry_safer(const situ_walk_image *image, uint32_t row,
                             const uint8_t *a, uint32_t a_len,
                             const uint8_t *b, uint32_t b_len)
{
	const uint8_t *at = image != NULL ? registry_row(image, row) : NULL;
	int64_t first = 0, second = 0;
	if (at == NULL || (at[13] != 1u && at[13] != 2u)
	    || situ_walk_registry_value(image, row, a, a_len, &first)
	       != SITU_WALK_OK
	    || situ_walk_registry_value(image, row, b, b_len, &second)
	       != SITU_WALK_OK) {
		return 0;
	}
	return at[13] == 1u ? second < first : second > first;
}

/* The name in row `row` of the names table matches `len` bytes of `want`:
 * 1, 0, or -1 where its offset leaves the image's own string pool. The
 * image's pool, not rows attached beside it, which carry no names. */
static int name_is(const situ_walk_image *image, uint32_t row,
                   const char *want, uint32_t len)
{
	const uint32_t id = u32_at(image->names + row * image->name_stride);
	if (image->strings == NULL || id >= image->strings_len) {
		return -1;
	}
	uint32_t n = 0u;
	while (id + n < image->strings_len && image->strings[id + n] != 0u) {
		n++;
	}
	if (id + n == image->strings_len) {
		return -1;	/* no terminator inside the pool */
	}
	return n == len && same_bytes(image->strings + id, (const uint8_t *)want,
	                              len);
}

/* Rows `first` to `first + count` of the names table, for `want`. */
static situ_walk_err name_find(const situ_walk_image *image, uint32_t first,
                               uint32_t count, const char *want, uint32_t len,
                               uint32_t *found)
{
	if (image == NULL || want == NULL || found == NULL) {
		return SITU_WALK_MALFORMED;
	}
	if (image->names == NULL) {
		return SITU_WALK_UNSUPPORTED;
	}
	if (first > image->name_count || count > image->name_count - first) {
		return SITU_WALK_MALFORMED;	/* fewer names than the tables */
	}
	for (uint32_t i = 0u; i < count; i++) {
		const int same = name_is(image, first + i, want, len);
		if (same < 0) {
			return SITU_WALK_MALFORMED;
		}
		if (same) {
			*found = i;
			return SITU_WALK_OK;
		}
	}
	return SITU_WALK_CONSTRAINT;
}

situ_walk_err situ_walk_struct_find(const situ_walk_image *image,
                                    const char *name, uint32_t len,
                                    uint32_t *shape)
{
	return name_find(image, 0u, image != NULL ? image->struct_count : 0u,
	                 name, len, shape);
}

situ_walk_err situ_walk_placement_find(const situ_walk_image *image,
                                       const char *path, uint32_t len,
                                       uint32_t *index)
{
	if (image == NULL) {
		return SITU_WALK_MALFORMED;
	}
	return name_find(image, image->struct_count, image->placement_count,
	                 path, len, index);
}

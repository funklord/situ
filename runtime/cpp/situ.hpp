/* situ.hpp -- the C++ face of the situ runtime.
 *
 * There is no second runtime. This is a header over `situ.h`, whose functions
 * are already `extern "C"`, because a second implementation of the same
 * arithmetic is a second thing to get wrong (decision 0017 makes the same
 * argument about codecs).
 *
 * What C++ adds is not speed. It is that three things C can only document
 * become things the compiler enforces:
 *
 *   * a byte array carries its length, so a caller cannot pass the pointer
 *     without it
 *   * an error cannot be ignored, because the return is [[nodiscard]]
 *   * a sealed region's view cannot be constructed at all except by the
 *     function that verifies it -- in C the struct is there to be filled in by
 *     anybody determined enough
 *
 * C++17, and freestanding: no allocation, no exceptions, no RTTI, and nothing
 * from the standard library beyond <cstdint> and <cstddef>. `span` below is
 * twenty lines rather than <span> for that reason -- a freestanding toolchain
 * may not ship the header, and the part of it worth having is small.
 */

#ifndef SITU_HPP
#define SITU_HPP

#include <cstddef>
#include <cstdint>

/* `situ.h` is C, and its casts are C casts. A C++ consumer building with
 * -Wold-style-cast read 14904 warnings from clang about a header it cannot
 * change, one schema at a time, and g++'s -Wuseless-cast 72 more about
 * widths that differ on other C targets (26.1239). Quieted for the C header
 * alone: the generated C++ is held to -Wold-style-cast itself. */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#if !defined(__clang__)
#pragma GCC diagnostic ignored "-Wuseless-cast"
#endif
#endif
#include "situ.h"
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

/* The runtime lives in `situ::rt`, not `situ`, because generated code lives in
 * `situ` by default and a schema is free to declare `struct message` or
 * `struct view`. A runtime that squatted on those names would make a
 * legitimate schema fail to compile for a reason the author could not see. */
namespace situ::rt {

/* Where a walk over a run stands, for a run's `_next` (0060): the C
 * runtime's `situ_cursor_t`, so the two backends hand out one shape.
 * Value-initialise it to start -- `::situ::rt::cursor c{};`. */
using cursor = situ_cursor_t;

/* The error codes, scoped. Same values as `situ_err_t`, so the two convert
 * freely and generated code can call the C runtime without translating. */
enum class err : int {
	ok         = SITU_OK,
	bounds     = SITU_ERR_BOUNDS,
	constraint = SITU_ERR_CONSTRAINT,
	version    = SITU_ERR_VERSION,
	tag        = SITU_ERR_TAG,
	stage      = SITU_ERR_STAGE,
	/* A view outlived a write that shifted layout under it (section 12.3).
	   Absent here for a long time while the C runtime had it, so a C++
	   caller could not name the condition it was being protected from. */
	stale      = SITU_ERR_STALE,
	/* Not an error in the way the others are: the bytes so far are a valid
	 * prefix and more are needed. Separate from `bounds`, which means a read
	 * went outside the buffer -- a bug or an attack. Conflating them makes a
	 * receiver treat normal progress as hostile. */
	truncated  = SITU_ERR_TRUNCATED,
	checksum   = SITU_ERR_CHECKSUM,
	/* A recursive type nested deeper than this build will follow (0054).
	 * Separate from `constraint`: past the format's own `[depth]` a message
	 * is malformed, past `[limit]` it is well formed and refused anyway --
	 * a statement about the reader rather than about the bytes. */
	depth      = SITU_ERR_DEPTH
};

constexpr bool ok(err e) noexcept { return e == err::ok; }

/* A pointer and a length that travel together.
 *
 * The C backend hands out a bare `uint8_t *` and a `_COUNT` macro, and nothing
 * makes a caller use the second with the first. This is the whole of what
 * <span> offers that matters here, and none of what it offers that does not.
 */
template <typename T>
class span {
public:
	constexpr span() noexcept : data_(nullptr), size_(0) {}
	constexpr span(T *data, std::size_t size) noexcept
	    : data_(data), size_(size) {}

	constexpr T          *data()  const noexcept { return data_; }
	constexpr std::size_t size()  const noexcept { return size_; }
	constexpr bool        empty() const noexcept { return size_ == 0; }

	constexpr T *begin() const noexcept { return data_; }
	constexpr T *end()   const noexcept { return data_ + size_; }

	constexpr T &operator[](std::size_t i) const noexcept { return data_[i]; }

private:
	T          *data_;
	std::size_t size_;
};

using bytes       = span<std::uint8_t>;
using const_bytes = span<const std::uint8_t>;

/* A message: the buffer, and the generation that invalidates views of it.
 *
 * Held by reference rather than owned. situ never allocates, so a message
 * wrapping a buffer it did not make has nothing to free, and a destructor
 * here would imply an ownership that does not exist.
 */
class message {
public:
	message(std::uint8_t *buffer, std::uint32_t length) noexcept
	{
		situ_msg_init(&raw_, buffer, length);
	}

	[[nodiscard]] err transmittable() const noexcept
	{
		return static_cast<err>(situ_msg_transmittable(&raw_));
	}

	/* The obligations over these bytes: a tag that no longer matches them
	 * (section 14.2), or a field that no longer equals what it derives from
	 * (section 16.1). One word for both, because a message is either ready
	 * to send or it is not.
	 *
	 * These are not [[nodiscard]]: they return nothing, and the thing a
	 * caller must not drop is `transmittable`, which is. */
	/* Section 12.3: something moved, so every view taken before now is
	 * stale. Called by the setters that can move a later member, which
	 * take this message for exactly that reason -- the cost is in the
	 * signature rather than in a comment somebody may not read.
	 *
	 * Not [[nodiscard]] and not an error: invalidation is a fact about
	 * the bytes, and the refusal happens later, on the stale view. */
	void touch() noexcept
	{
		situ_msg_touch(&raw_);
	}

	void mark_dirty(std::uint32_t bits) noexcept
	{
		situ_msg_mark_dirty(&raw_, bits);
	}

	void clear_dirty(std::uint32_t bits) noexcept
	{
		situ_msg_clear_dirty(&raw_, bits);
	}

	[[nodiscard]] bool is_stale(std::uint32_t bits) const noexcept
	{
		return (raw_.dirty & bits) != 0u;
	}

	situ_msg_t       *raw()       noexcept { return &raw_; }
	const situ_msg_t *raw() const noexcept { return &raw_; }

private:
	situ_msg_t raw_;
};

/* A view: a base, a limit, and the generation it was taken at.
 *
 * A value, deliberately. It owns nothing and refers to bytes somebody else
 * holds, so copying it is free and correct, and a destructor would be a lie
 * about what it is. Section 12.3's invalidation rule is a generation check,
 * not a lifetime.
 */
class view {
public:
	constexpr view() noexcept : raw_{nullptr, 0, 0, nullptr} {}
	explicit constexpr view(situ_view_t raw) noexcept : raw_(raw) {}

	constexpr situ_view_t raw() const noexcept { return raw_; }

	/* The bytes this view maps, checked on the way past (12.3).
	 *
	 * Every generated read and write reaches them through here rather
	 * than through `raw_.base`, which is what makes the check real: there
	 * is no single point where an accessor begins and exactly one point
	 * where the bytes are reached, so the guarantee follows the data
	 * rather than a list somebody has to keep complete.
	 *
	 * `situ_base` is the C runtime's, so both backends trap in the same
	 * place on the same condition; it compiles to `raw_.base` in a
	 * release build. Not `constexpr` any more, because the check is not:
	 * nothing here was evaluating a view at compile time. */
	std::uint8_t  *base()  const noexcept { return situ_base(raw_); }
	constexpr std::uint32_t  limit() const noexcept { return raw_.limit; }

protected:
	situ_view_t raw_;
};

/* Size-expression arithmetic (14.2b). `situ_nonneg_u32`'s counterparts; see
 * there for why a leaf is bounded and why the result saturates at both ends. */
/* Two names rather than an overload pair: `leaf(uint8_t)` is ambiguous
 * between them, and every narrow field promotes. The caller knows the sign
 * from the schema, so it says which. */
constexpr std::int64_t leaf_u(std::uint64_t value) noexcept
{
	if (value > static_cast<std::uint64_t>(SITU_LEAF_MAX)) {
		return SITU_LEAF_MAX;
	}
	return static_cast<std::int64_t>(value);
}

/* `leaf_u`'s sibling, saturating at the signed maximum rather than at
 * `LEAF_MAX`: a byte count handed to a caller saturates at the type's own
 * maximum, where a leaf that places a member is held to `LEAF_MAX`. See
 * `situ_saturate_i64` in the C runtime for why a plain cast will not do. */
constexpr std::int64_t saturate_i64(std::uint64_t value) noexcept
{
	if (value > static_cast<std::uint64_t>(INT64_MAX)) {
		return INT64_MAX;
	}
	return static_cast<std::int64_t>(value);
}

constexpr std::int64_t leaf_i(std::int64_t value) noexcept
{
	if (value > SITU_LEAF_MAX) {
		return SITU_LEAF_MAX;
	}
	if (value < -SITU_LEAF_MAX) {
		return -SITU_LEAF_MAX;
	}
	return value;
}

/* A read held to 2^`bits` - 1, where a size divides or compares it: C's
 * `situ_upto_u64`, and why is there. */
constexpr std::int64_t upto_u(std::uint32_t bits, std::uint64_t value) noexcept
{
	const std::uint64_t most = (std::uint64_t{1} << bits) - 1u;

	return static_cast<std::int64_t>(value > most ? most : value);
}

constexpr std::int64_t upto_i(std::uint32_t bits, std::int64_t value) noexcept
{
	const std::int64_t most = (std::int64_t{1} << bits) - 1;

	return value > most ? most : value < -most ? -most : value;
}

constexpr std::uint32_t nonneg(std::int64_t value) noexcept
{
	if (value <= 0) {
		return 0u;
	}
	if (value > static_cast<std::int64_t>(UINT32_MAX)) {
		return UINT32_MAX;
	}
	return static_cast<std::uint32_t>(value);
}

}  /* namespace situ::rt */

#endif /* SITU_HPP */

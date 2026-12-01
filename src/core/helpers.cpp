// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.core:helpers;
import :crypto;
import std;

export namespace potassium
{
/// @ingroup potassium_core
/// Test equality in constant time for a given input length.
/// Spans of different lengths compare unequal.
bool constant_time_equal(std::span<std::byte const> left, std::span<std::byte const> right) noexcept;

/// @ingroup potassium_core
/// Compare unsigned little-endian integers in constant time for a given input length.
/// @pre Both spans have the same size.
std::strong_ordering compare_le(std::span<std::byte const> left, std::span<std::byte const> right) noexcept;

/// @ingroup potassium_core
/// Increment an unsigned little-endian integer in place, wrapping at its fixed width.
void increment_le(std::span<std::byte> value) noexcept;

/// @ingroup potassium_core
/// Add an unsigned little-endian integer to the destination, wrapping at its fixed width.
/// @pre Both spans have the same size and are disjoint or exactly coincide.
void add_le(std::span<std::byte> value, std::span<std::byte const> addend) noexcept;

/// @ingroup potassium_core
/// Subtract an unsigned little-endian integer from the destination, wrapping at its fixed width.
/// @pre Both spans have the same size and are disjoint or exactly coincide.
void sub_le(std::span<std::byte> value, std::span<std::byte const> subtrahend) noexcept;

/// @ingroup potassium_core
/// Test whether all bytes are zero in constant time for a given input length.
bool is_zero(std::span<std::byte const> bytes) noexcept;

/// @ingroup potassium_memory
/// Ask libsodium to overwrite bytes below the current stack frame on supported platforms.
/// @pre At least @p size bytes are available on the stack.
void wipe_stack(std::size_t size) noexcept;

/// @ingroup potassium_core
/// Apply ISO/IEC 7816-4 padding in place, adding a block when the message is already aligned.
/// The first @p message_size bytes contain the message and the rest of @p buffer is padding capacity.
/// @return The padded prefix, or errc::crypto_failed if the sizes are invalid or the buffer is too small.
std::expected<std::span<std::byte>, errc> pad(std::span<std::byte> buffer, std::size_t message_size, std::size_t block_size, std::nothrow_t) noexcept;

/// @ingroup potassium_core
/// Apply ISO/IEC 7816-4 padding in place.
/// @see The std::nothrow overload for buffer and sizing semantics.
/// @throws crypto_error If padding fails.
std::span<std::byte> pad(std::span<std::byte> buffer, std::size_t message_size, std::size_t block_size);

/// @ingroup potassium_core
/// Validate ISO/IEC 7816-4 padding.
/// The padded length must be a nonzero multiple of the block size.
/// @return The message prefix, or errc::crypto_failed if the padding or block size is invalid.
std::expected<std::span<std::byte const>, errc> unpad(std::span<std::byte const> padded, std::size_t block_size, std::nothrow_t) noexcept;

/// @ingroup potassium_core
/// Validate ISO/IEC 7816-4 padding and return the message prefix.
/// @throws crypto_error If unpadding fails.
std::span<std::byte const> unpad(std::span<std::byte const> padded, std::size_t block_size);
}  // namespace potassium

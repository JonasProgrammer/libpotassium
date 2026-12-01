// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>
#include <cassert>

module potassium.core;
import std;

namespace potassium
{
bool constant_time_equal(std::span<std::byte const> left, std::span<std::byte const> right) noexcept
{
    return left.size() == right.size() && (left.empty() || sodium_memcmp(left.data(), right.data(), left.size()) == 0);
}

std::strong_ordering compare_le(std::span<std::byte const> left, std::span<std::byte const> right) noexcept
{
    assert(left.size() == right.size());
    if (left.empty()) return std::strong_ordering::equal;
    return sodium_compare(reinterpret_cast<unsigned char const*>(left.data()), reinterpret_cast<unsigned char const*>(right.data()), left.size()) <=> 0;
}

void increment_le(std::span<std::byte> value) noexcept
{
    if (!value.empty()) sodium_increment(reinterpret_cast<unsigned char*>(value.data()), value.size());
}

void add_le(std::span<std::byte> value, std::span<std::byte const> addend) noexcept
{
    assert(value.size() == addend.size());
    if (!value.empty()) sodium_add(reinterpret_cast<unsigned char*>(value.data()), reinterpret_cast<unsigned char const*>(addend.data()), value.size());
}

void sub_le(std::span<std::byte> value, std::span<std::byte const> subtrahend) noexcept
{
    assert(value.size() == subtrahend.size());
    if (!value.empty()) sodium_sub(reinterpret_cast<unsigned char*>(value.data()), reinterpret_cast<unsigned char const*>(subtrahend.data()), value.size());
}

bool is_zero(std::span<std::byte const> bytes) noexcept
{
    return bytes.empty() || sodium_is_zero(reinterpret_cast<unsigned char const*>(bytes.data()), bytes.size()) == 1;
}

void wipe_stack(std::size_t size) noexcept
{
    if (size != 0) sodium_stackzero(size);
}

std::expected<std::span<std::byte>, errc> pad(std::span<std::byte> buffer, std::size_t message_size, std::size_t block_size, std::nothrow_t) noexcept
{
    if (block_size == 0 || message_size > buffer.size() || block_size - message_size % block_size > buffer.size() - message_size) return std::unexpected(errc::crypto_failed);

    std::size_t padded_size;
    if (sodium_pad(&padded_size, reinterpret_cast<unsigned char*>(buffer.data()), message_size, block_size, buffer.size()) != 0) return std::unexpected(errc::crypto_failed);
    return buffer.first(padded_size);
}

std::span<std::byte> pad(std::span<std::byte> buffer, std::size_t message_size, std::size_t block_size)
{
    auto result = pad(buffer, message_size, block_size, std::nothrow);
    if (!result) throw_error(result.error());
    return *result;
}

std::expected<std::span<std::byte const>, errc> unpad(std::span<std::byte const> padded, std::size_t block_size, std::nothrow_t) noexcept
{
    if (block_size == 0 || padded.empty() || padded.size() % block_size != 0) return std::unexpected(errc::crypto_failed);

    std::size_t message_size;
    if (sodium_unpad(&message_size, reinterpret_cast<unsigned char const*>(padded.data()), padded.size(), block_size) != 0) return std::unexpected(errc::crypto_failed);
    return padded.first(message_size);
}

std::span<std::byte const> unpad(std::span<std::byte const> padded, std::size_t block_size)
{
    auto result = unpad(padded, block_size, std::nothrow);
    if (!result) throw_error(result.error());
    return *result;
}
}  // namespace potassium

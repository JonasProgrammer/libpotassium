// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>
module potassium.core;
import :hex;
import std;

namespace potassium
{

bool init(std::nothrow_t const&) noexcept
{
    // will return -1 on error, 0 on first init and 1 for subsequent inits
    return sodium_init() != -1;
}

void init()
{
    if (!init(std::nothrow)) throw std::runtime_error{"Failed to initialize sodium"};
}

crypto_error::crypto_error()
    : std::runtime_error{"Cryptographic operation failed"}
{
}

void throw_error(errc error)
{
    if (error == errc::allocation_failed) throw std::bad_alloc{};
    throw crypto_error{};
}

void random_fill(std::span<std::byte> bytes) noexcept
{
    if (!bytes.empty()) randombytes_buf(bytes.data(), bytes.size());
}

void wipe(std::span<std::byte> bytes) noexcept
{
    if (!bytes.empty()) sodium_memzero(bytes.data(), bytes.size());
}

secure_buffer::secure_buffer(std::size_t size)
    : storage_(size)
{
}

}  // namespace potassium

namespace potassium::detail
{
void bin2hex_runtime(std::span<std::byte const> bin, std::span<char> hex) noexcept
{
    sodium_bin2hex(hex.data(), hex.size(), reinterpret_cast<unsigned char const*>(bin.data()), bin.size());
}

std::expected<std::span<std::byte>, errc> hex2bin_runtime(std::string_view hex, std::span<std::byte> bin, char const* ignore, char const** hex_end) noexcept
{
    unsigned char unused;
    auto* out = bin.empty() ? &unused : reinterpret_cast<unsigned char*>(bin.data());
    auto* input = hex.data() ? hex.data() : "";
    // Some libsodium versions treat the terminator of the ignore string as an ignored byte.
    auto const prefix = ignore ? hex.substr(0, hex.find('\0')) : hex;
    std::size_t written;
    auto status = sodium_hex2bin(out, bin.size(), input, prefix.size(), ignore, &written, hex_end);
    if (hex_end && !hex.data()) *hex_end = nullptr;
    if (status != 0 || (!hex_end && prefix.size() != hex.size())) return std::unexpected(errc::crypto_failed);
    return bin.first(written);
}
}  // namespace potassium::detail

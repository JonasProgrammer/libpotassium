// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>
module potassium.core;
import :base64;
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

void random_fill(std::span<std::byte> bytes, key_ref<random_seed_tag> seed) noexcept
{
    static_assert(key_traits<random_seed_tag>::size == randombytes_SEEDBYTES);
    if (!bytes.empty()) randombytes_buf_deterministic(bytes.data(), bytes.size(), reinterpret_cast<unsigned char const*>(seed.bytes().data()));
}

std::uint32_t random_uint32() noexcept
{
    return randombytes_random();
}

std::uint32_t random_uniform(std::uint32_t upper_bound) noexcept
{
    return randombytes_uniform(upper_bound);
}

void random_stir() noexcept
{
    randombytes_stir();
}

bool random_close(std::nothrow_t) noexcept
{
    return randombytes_close() == 0;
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
void bin2base64_runtime(std::span<std::byte const> bin, std::span<char> base64, base64_variant variant) noexcept
{
    unsigned char const unused{};
    auto const* input = bin.empty() ? &unused : reinterpret_cast<unsigned char const*>(bin.data());
    sodium_bin2base64(base64.data(), base64.size(), input, bin.size(), std::to_underlying(variant));
}

std::expected<std::span<std::byte>, errc> base642bin_runtime(std::string_view base64, std::span<std::byte> bin, base64_variant variant, char const* ignore, char const** base64_end) noexcept
{
    unsigned char unused;
    auto* out = bin.empty() ? &unused : reinterpret_cast<unsigned char*>(bin.data());
    auto const* input = base64.data() ? base64.data() : "";
    // Keep an embedded null at the stopping position even on libsodium versions that ignore it.
    auto const prefix = ignore ? base64.substr(0, base64.find('\0')) : base64;
    std::size_t written;
    auto const status = sodium_base642bin(out, bin.size(), input, prefix.size(), ignore, &written, base64_end, std::to_underlying(variant));
    if (base64_end && !base64.data()) *base64_end = nullptr;
    if (status != 0 || (!base64_end && prefix.size() != base64.size())) return std::unexpected(errc::crypto_failed);
    return bin.first(written);
}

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

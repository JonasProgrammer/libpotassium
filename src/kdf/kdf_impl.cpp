// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>
#include <cassert>

module potassium.kdf;

import potassium.internal;
import std;

namespace potassium::kdf
{
namespace
{
using internal::disjoint_bytes;
using internal::sodium_bytes;

static_assert(hkdf_traits<hkdf_sha256>::prk_size == crypto_kdf_hkdf_sha256_KEYBYTES);
static_assert(hkdf_traits<hkdf_sha512>::prk_size == crypto_kdf_hkdf_sha512_KEYBYTES);
static_assert(hkdf_traits<hkdf_sha256>::output_size_max == crypto_kdf_hkdf_sha256_BYTES_MAX);
static_assert(hkdf_traits<hkdf_sha512>::output_size_max == crypto_kdf_hkdf_sha512_BYTES_MAX);

template <hkdf_algorithm A>
constexpr auto extract = std::same_as<A, hkdf_sha256> ? crypto_kdf_hkdf_sha256_extract : crypto_kdf_hkdf_sha512_extract;

template <hkdf_algorithm A>
constexpr auto expand = std::same_as<A, hkdf_sha256> ? crypto_kdf_hkdf_sha256_expand : crypto_kdf_hkdf_sha512_expand;
}  // namespace

template <hkdf_algorithm A>
std::expected<void, errc> extract_into(std::span<std::byte const> salt, std::span<std::byte const> input, key_out<prk_tag<A>> out, std::nothrow_t const&) noexcept
{
    auto prk = out.bytes();
    assert(disjoint_bytes(prk, salt));
    assert(disjoint_bytes(prk, input));
    constexpr unsigned char empty{};
    if (extract<A>(sodium_bytes(prk.data()), salt.empty() ? &empty : sodium_bytes(salt.data()), salt.size(), input.empty() ? &empty : sodium_bytes(input.data()), input.size()) != 0)
    {
        wipe(prk);
        return std::unexpected(errc::crypto_failed);
    }
    return {};
}

template <hkdf_algorithm A>
std::expected<void, errc> expand_into(key_ref<prk_tag<A>> prk, std::span<std::byte const> info, std::span<std::byte> out, std::nothrow_t const&) noexcept
{
    if (out.size() > hkdf_traits<A>::output_size_max) return std::unexpected(errc::crypto_failed);
    assert(disjoint_bytes(out, prk.bytes()));
    assert(disjoint_bytes(out, info));
    if (out.empty()) return {};

    char const* context = info.empty() ? "" : reinterpret_cast<char const*>(info.data());
    if (expand<A>(sodium_bytes(out.data()), out.size(), context, info.size(), sodium_bytes(prk.bytes().data())) != 0)
    {
        wipe(out);
        return std::unexpected(errc::crypto_failed);
    }
    return {};
}

template std::expected<void, errc> extract_into<hkdf_sha256>(std::span<std::byte const>, std::span<std::byte const>, key_out<prk_tag<hkdf_sha256>>, std::nothrow_t const&) noexcept;
template std::expected<void, errc> extract_into<hkdf_sha512>(std::span<std::byte const>, std::span<std::byte const>, key_out<prk_tag<hkdf_sha512>>, std::nothrow_t const&) noexcept;
template std::expected<void, errc> expand_into<hkdf_sha256>(key_ref<prk_tag<hkdf_sha256>>, std::span<std::byte const>, std::span<std::byte>, std::nothrow_t const&) noexcept;
template std::expected<void, errc> expand_into<hkdf_sha512>(key_ref<prk_tag<hkdf_sha512>>, std::span<std::byte const>, std::span<std::byte>, std::nothrow_t const&) noexcept;
}  // namespace potassium::kdf

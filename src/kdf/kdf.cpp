// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @brief HMAC-based extract-and-expand key derivation.
export module potassium.kdf;

export import potassium.core;
import std;

export namespace potassium::kdf
{
/// HKDF with HMAC-SHA-256.
struct hkdf_sha256;
/// HKDF with HMAC-SHA-512.
struct hkdf_sha512;

/// A supported HKDF algorithm.
template <class A>
concept hkdf_algorithm = std::same_as<A, hkdf_sha256> || std::same_as<A, hkdf_sha512>;

/// Pseudorandom key purpose for an HKDF algorithm.
template <hkdf_algorithm A>
struct prk_tag;

/// Dimensions for an HKDF algorithm.
template <hkdf_algorithm A>
struct hkdf_traits
{
    /// Extracted pseudorandom key length in bytes.
    static constexpr std::size_t prk_size = std::same_as<A, hkdf_sha256> ? 32 : 64;
    /// Maximum output length of an expand operation in bytes.
    static constexpr std::size_t output_size_max = 255 * prk_size;
};
}  // namespace potassium::kdf

export namespace potassium
{
/// Storage extent for extracted pseudorandom key material.
template <kdf::hkdf_algorithm A>
struct key_traits<kdf::prk_tag<A>>
{
    static constexpr std::size_t size = kdf::hkdf_traits<A>::prk_size;
};
}  // namespace potassium

export namespace potassium::kdf
{
/// Extract a pseudorandom key from input keying material using RFC 5869 HKDF.
/// @pre The destination is disjoint from salt and input keying material.
/// @note An empty salt selects the RFC 5869 default salt.
template <hkdf_algorithm A>
std::expected<void, errc> extract_into(std::span<std::byte const> salt, std::span<std::byte const> input, key_out<prk_tag<A>> out, std::nothrow_t const&) noexcept;

/// @overload
template <hkdf_algorithm A>
void extract_into(std::span<std::byte const> salt, std::span<std::byte const> input, key_out<prk_tag<A>> out)
{
    auto result = extract_into<A>(salt, input, out, std::nothrow);
    if (!result) throw_error(result.error());
}

/// Expand the pseudorandom key into a caller-selected amount of keying material.
/// @param info RFC 5869 context and application-specific information, which may be empty.
/// @note Info deliberately uses char as an exception to the std::byte-first API, matching libsodium's HKDF context parameter.
/// Both views pass the full sequence of octets, including any embedded zeros.
/// @pre The destination is disjoint from the pseudorandom key and info.
/// @note An output length beyond hkdf_traits<A>::output_size_max returns errc::crypto_failed without modifying output.
template <hkdf_algorithm A>
std::expected<void, errc> expand_into(key_ref<prk_tag<A>> prk, std::span<char const> info, std::span<std::byte> out, std::nothrow_t const&) noexcept;

/// @overload
template <hkdf_algorithm A>
std::expected<void, errc> expand_into(key_ref<prk_tag<A>> prk, std::string_view info, std::span<std::byte> out, std::nothrow_t const&) noexcept
{
    return expand_into<A>(prk, std::span{info}, out, std::nothrow);
}

/// @overload
template <hkdf_algorithm A>
void expand_into(key_ref<prk_tag<A>> prk, std::span<char const> info, std::span<std::byte> out)
{
    auto result = expand_into<A>(prk, info, out, std::nothrow);
    if (!result) throw_error(result.error());
}

/// @overload
template <hkdf_algorithm A>
void expand_into(key_ref<prk_tag<A>> prk, std::string_view info, std::span<std::byte> out)
{
    auto result = expand_into<A>(prk, info, out, std::nothrow);
    if (!result) throw_error(result.error());
}
}  // namespace potassium::kdf

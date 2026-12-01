// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @brief HMAC-based extract-and-expand key derivation.
/// @see potassium_kdf
export module potassium.kdf;

export import potassium.core;
import std;

/// @defgroup potassium_kdf HKDF key derivation
/// @brief Extract a pseudorandom key and expand it into application-specific keying material.
///
/// Import @c potassium.kdf.
/// Choose @ref potassium::kdf::hkdf_sha256 or @ref potassium::kdf::hkdf_sha512 for
/// both stages and use the corresponding @ref potassium::kdf::prk_tag for intermediate storage.

/// @brief HMAC-based extract-and-expand key derivation.
/// @see potassium_kdf
export namespace potassium::kdf
{
/// @struct potassium::kdf::hkdf_sha256
/// @brief HKDF with HMAC-SHA-256.
/// @ingroup potassium_kdf
struct hkdf_sha256;
/// @struct potassium::kdf::hkdf_sha512
/// @brief HKDF with HMAC-SHA-512.
/// @ingroup potassium_kdf
struct hkdf_sha512;

/// @brief A supported HKDF algorithm.
/// @ingroup potassium_kdf
template <class A>
concept hkdf_algorithm = std::same_as<A, hkdf_sha256> || std::same_as<A, hkdf_sha512>;

/// @struct potassium::kdf::prk_tag
/// @brief Pseudorandom key purpose for an HKDF algorithm.
/// @ingroup potassium_kdf
template <hkdf_algorithm A>
struct prk_tag;

/// @brief Dimensions for an HKDF algorithm.
/// @ingroup potassium_kdf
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
/// @ingroup potassium_kdf
/// Storage extent for extracted pseudorandom key material.
template <kdf::hkdf_algorithm A>
struct key_traits<kdf::prk_tag<A>>
{
    /// Required key length in bytes for HKDF algorithm A.
    static constexpr std::size_t size = kdf::hkdf_traits<A>::prk_size;
};
}  // namespace potassium

export namespace potassium::kdf
{
/// @brief Extract a pseudorandom key from input keying material using RFC 5869 HKDF.
/// @param salt Optional HKDF salt. An empty span selects the RFC 5869 default salt.
/// @param input Input keying material.
/// @param[out] out Destination for the pseudorandom key.
/// @pre The destination is disjoint from salt and input keying material.
/// @return Success, or errc::crypto_failed after wiping the destination.
/// @ingroup potassium_kdf
template <hkdf_algorithm A>
std::expected<void, errc> extract_into(std::span<std::byte const> salt, std::span<std::byte const> input, key_out<prk_tag<A>> out, std::nothrow_t const&) noexcept;

/// @brief Extract a pseudorandom key from input keying material using RFC 5869 HKDF.
/// @param salt Optional HKDF salt. An empty span selects the RFC 5869 default salt.
/// @param input Input keying material.
/// @param[out] out Destination for the pseudorandom key.
/// @pre The destination is disjoint from salt and input keying material.
/// @throws crypto_error If extraction fails. The destination is wiped.
/// @ingroup potassium_kdf
template <hkdf_algorithm A>
void extract_into(std::span<std::byte const> salt, std::span<std::byte const> input, key_out<prk_tag<A>> out)
{
    auto result = extract_into<A>(salt, input, out, std::nothrow);
    if (!result) throw_error(result.error());
}

/// @brief Expand the pseudorandom key into a caller-selected amount of keying material.
/// @anchor potassium_hkdf_expand
/// @param prk Pseudorandom key from the matching extract stage.
/// @param info Optional application-specific context. Pass a sized view to include embedded zeros in text.
/// @param[out] out Destination whose length determines the amount of derived keying material.
/// @pre The destination is disjoint from the pseudorandom key and info.
/// @return Success, or errc::crypto_failed. If the requested length exceeds @c hkdf_traits<A>::output_size_max,
/// the destination is untouched. A backend failure wipes it.
/// @ingroup potassium_kdf
template <hkdf_algorithm A>
std::expected<void, errc> expand_into(key_ref<prk_tag<A>> prk, std::string_view info, std::span<std::byte> out, std::nothrow_t const&) noexcept;

/// @brief Expand a pseudorandom key with a sized character buffer as the context.
/// @see @ref potassium_hkdf_expand "Expansion with context"
/// @ingroup potassium_kdf
template <hkdf_algorithm A, class Info>
    requires std::is_nothrow_convertible_v<Info&&, std::span<char const>> && (!std::convertible_to<Info &&, std::string_view>)
std::expected<void, errc> expand_into(key_ref<prk_tag<A>> prk, Info&& info, std::span<std::byte> out, std::nothrow_t const&) noexcept
{
    std::span<char const> chars = std::forward<Info>(info);
    return expand_into<A>(prk, std::string_view{chars.data(), chars.size()}, out, std::nothrow);
}

/// @brief Expand a pseudorandom key with empty context.
/// @see @ref potassium_hkdf_expand "Expansion with context"
/// @ingroup potassium_kdf
template <hkdf_algorithm A>
std::expected<void, errc> expand_into(key_ref<prk_tag<A>> prk, std::span<std::byte> out, std::nothrow_t const&) noexcept
{
    return expand_into<A>(prk, std::string_view{}, out, std::nothrow);
}

/// @brief Expand the pseudorandom key into a caller-selected amount of keying material.
/// @param prk Pseudorandom key from the matching extract stage.
/// @param info Optional application-specific context. Pass a sized view to include embedded zeros in text.
/// @param[out] out Destination whose length determines the amount of derived keying material.
/// @pre The destination is disjoint from the pseudorandom key and info.
/// @throws crypto_error If the requested length exceeds @c hkdf_traits<A>::output_size_max or the backend fails.
/// The destination is untouched for an oversized request and wiped on backend failure.
/// @ingroup potassium_kdf
template <hkdf_algorithm A>
void expand_into(key_ref<prk_tag<A>> prk, std::string_view info, std::span<std::byte> out)
{
    auto result = expand_into<A>(prk, info, out, std::nothrow);
    if (!result) throw_error(result.error());
}

/// @brief Expand a pseudorandom key with a sized character buffer as the context or throw.
/// @see @ref potassium_hkdf_expand "Expansion with context"
/// @ingroup potassium_kdf
template <hkdf_algorithm A, class Info>
    requires std::is_nothrow_convertible_v<Info&&, std::span<char const>> && (!std::convertible_to<Info &&, std::string_view>)
void expand_into(key_ref<prk_tag<A>> prk, Info&& info, std::span<std::byte> out)
{
    auto result = expand_into<A>(prk, std::forward<Info>(info), out, std::nothrow);
    if (!result) throw_error(result.error());
}

/// @brief Expand a pseudorandom key with empty context or throw.
/// @see @ref potassium_hkdf_expand "Expansion with context"
/// @ingroup potassium_kdf
template <hkdf_algorithm A>
void expand_into(key_ref<prk_tag<A>> prk, std::span<std::byte> out)
{
    auto result = expand_into<A>(prk, out, std::nothrow);
    if (!result) throw_error(result.error());
}
}  // namespace potassium::kdf

// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @brief One-shot HMAC computation and constant-time verification.
/// @see potassium_auth
export module potassium.auth;

export import potassium.hash;
import potassium.internal;
import std;

/// @defgroup potassium_auth HMAC authentication
/// @brief Compute or verify a fixed-size HMAC tag.
///
/// Import @c potassium.auth.
/// The one-shot operations use a 32-byte key and default to HMAC-SHA-512 truncated to 256 bits.
/// Supply the key as a `key_ref<hmac_key_tag<A>>` or a convertible lvalue key owner.
/// The tag spans have a fixed extent of `auth_traits<A>::tag_size` bytes.
/// For incremental input or other key lengths, use @ref potassium::hash::keyed_hasher.

/// @cond INTERNAL
namespace potassium::auth::detail
{
template <class A>
using key_type = std::type_identity_t<key_ref<hmac_key_tag<A>>>;

template <class A, class Byte>
using tag_span = std::span<Byte, auth_traits<A>::tag_size>;
}  // namespace potassium::auth::detail

/// @endcond

/// @brief HMAC algorithms, typed keys, and one-shot message authentication.
/// @details Choose @ref potassium::auth::hmac_sha256, @ref potassium::auth::hmac_sha512,
/// or @ref potassium::auth::hmac_sha512256 (the default).
/// Use @ref potassium::hash::keyed_hasher for incremental messages.
export namespace potassium::auth
{
/// @brief Public fixed-size HMAC tag with constant-time equality for tags of the same algorithm.
/// @ingroup potassium_auth
template <hmac_algorithm A = default_algorithm>
using tag_buffer = hash::tag_buffer<A>;

/// @brief Write a tag into an exactly sized destination.
/// @param key Fixed-size authentication key for A.
/// @param message Bytes to authenticate, possibly empty.
/// @param[out] out Destination for the tag bytes in wire order.
/// @pre Output is disjoint from all inputs.
/// @ingroup potassium_auth
template <hmac_algorithm A = default_algorithm>
void authenticate_into(detail::key_type<A> key, std::span<std::byte const> message, detail::tag_span<A, std::byte> out) noexcept
{
    detail::hmac_ops<A>::authenticate(key, message, out);
}

/// @brief Compute a tag without allocating.
/// @param key Fixed-size authentication key for A.
/// @param message Bytes to authenticate, possibly empty.
/// @return Authentication tag for the supplied key and message.
/// @ingroup potassium_auth
template <hmac_algorithm A = default_algorithm>
[[nodiscard]] tag_buffer<A> authenticate(detail::key_type<A> key, std::span<std::byte const> message) noexcept
{
    tag_buffer<A> tag;
    authenticate_into<A>(key, message, tag.storage);
    return tag;
}

/// @brief Verify a tag in constant time.
/// @param key Fixed-size authentication key used to compute the expected tag.
/// @param message Received message bytes, possibly empty.
/// @param tag Received tag for the selected HMAC algorithm.
/// @return Success if the tag matches, or errc::crypto_failed.
/// @ingroup potassium_auth
template <hmac_algorithm A = default_algorithm>
std::expected<void, errc> verify(detail::key_type<A> key, std::span<std::byte const> message, detail::tag_span<A, std::byte const> tag, std::nothrow_t) noexcept
{
    if (!detail::hmac_ops<A>::verify(key, message, tag)) return std::unexpected(errc::crypto_failed);
    return {};
}

/// @brief Verify a tag in constant time.
/// @param key Fixed-size authentication key used to compute the expected tag.
/// @param message Received message bytes, possibly empty.
/// @param tag Received tag for the selected HMAC algorithm.
/// @throws crypto_error If the tag does not match.
/// @ingroup potassium_auth
template <hmac_algorithm A = default_algorithm>
void verify(detail::key_type<A> key, std::span<std::byte const> message, detail::tag_span<A, std::byte const> tag)
{
    internal::unwrap(verify<A>(key, message, tag, std::nothrow));
}

/// @brief Compatibility alias for the keyed HMAC stream.
/// @details The default specialization is @c potassium::hash::keyed_hasher<potassium::auth::default_algorithm>.
/// @deprecated Use @ref potassium::hash::keyed_hasher with the HMAC algorithm tag and storage policy.
/// @ingroup potassium_auth
template <hmac_algorithm A = default_algorithm, class Storage = typename hash::keyed_hash_traits<A>::default_storage>
using authenticator [[deprecated("Use potassium::hash::keyed_hasher<A, Storage> for streaming HMAC")]] = hash::keyed_hasher<A, Storage>;
}  // namespace potassium::auth

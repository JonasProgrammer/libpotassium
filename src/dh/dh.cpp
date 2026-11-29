// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @brief Raw Diffie-Hellman key agreement.
/// @see potassium_dh
export module potassium.dh;

export import potassium.core;
import std;

/// @defgroup potassium_dh X25519 key agreement
/// @brief Generate X25519 keys and compute raw shared material.
///
/// Import @c potassium.dh.
/// Pass the raw shared material to a protocol's key derivation step.

/// @brief Raw X25519 key agreement and key generation.
/// @see potassium_dh
export namespace potassium::dh
{
/// @struct potassium::dh::x25519
/// @ingroup potassium_dh
/// @brief X25519 algorithm identity.
struct x25519;
/// @struct potassium::dh::private_key_tag
/// @ingroup potassium_dh
/// @brief Confidential X25519 private key purpose.
struct private_key_tag;
/// @struct potassium::dh::shared_secret_tag
/// @ingroup potassium_dh
/// @brief Confidential X25519 raw shared material purpose.
struct shared_secret_tag;
}  // namespace potassium::dh

export namespace potassium
{
/// @ingroup potassium_dh
/// X25519 wire and key dimensions in bytes.
template <>
struct algorithm_traits<dh::x25519>
{
    static constexpr std::size_t public_key_size = 32;     ///< Encoded public key length in bytes.
    static constexpr std::size_t secret_key_size = 32;     ///< Private key length in bytes.
    static constexpr std::size_t shared_secret_size = 32;  ///< Raw shared material length in bytes.
};

/// @ingroup potassium_dh
/// Size and generator for an X25519 private key.
template <>
struct key_traits<dh::private_key_tag>
{
    /// Generate the private key from uniformly random bytes.
    using generator = random_key_generator;
    /// Private key length in bytes.
    static constexpr std::size_t size = algorithm_traits<dh::x25519>::secret_key_size;
};

/// @ingroup potassium_dh
/// Size of raw X25519 shared material.
template <>
struct key_traits<dh::shared_secret_tag>
{
    /// Raw shared material length in bytes.
    static constexpr std::size_t size = algorithm_traits<dh::x25519>::shared_secret_size;
};
}  // namespace potassium

export namespace potassium::dh
{
/// @brief Writable destination for an encoded X25519 public key.
/// @ingroup potassium_dh
using public_key_out = std::span<std::byte, algorithm_traits<x25519>::public_key_size>;

/// @brief Generate a fresh X25519 key pair directly in caller storage.
/// @param[out] pub Destination for the encoded public key.
/// @param[out] key Destination for the matching private key.
/// @pre The public and private destinations are disjoint.
/// @return Success, or errc::crypto_failed after wiping both destinations.
/// @ingroup potassium_dh
std::expected<void, errc> generate_keypair_into(public_key_out pub, key_out<private_key_tag> key, std::nothrow_t const&) noexcept;
/// @brief Generate a fresh X25519 key pair directly in caller storage.
/// @param[out] pub Destination for the encoded public key.
/// @param[out] key Destination for the matching private key.
/// @pre The public and private destinations are disjoint.
/// @throws crypto_error If key generation fails. Both destinations are wiped.
/// @ingroup potassium_dh
void generate_keypair_into(public_key_out pub, key_out<private_key_tag> key);

/// @brief Derive the encoded public key matching a local private key.
/// @param key Local X25519 private key.
/// @param[out] pub Destination for the encoded public key.
/// @pre The public destination is disjoint from the private key.
/// @return Success, or errc::crypto_failed after wiping the destination.
/// @ingroup potassium_dh
std::expected<void, errc> public_key_into(key_ref<private_key_tag> key, public_key_out pub, std::nothrow_t const&) noexcept;
/// @brief Derive the encoded public key matching a local private key.
/// @param key Local X25519 private key.
/// @param[out] pub Destination for the encoded public key.
/// @pre The public destination is disjoint from the private key.
/// @throws crypto_error If derivation fails. The destination is wiped.
/// @ingroup potassium_dh
void public_key_into(key_ref<private_key_tag> key, public_key_out pub);

/// @brief Write raw X25519 shared material for a protocol key derivation step.
/// @param key Local X25519 private key.
/// @param peer Peer's encoded X25519 public key.
/// @param[out] out Destination for the raw shared material.
/// @pre The destination is disjoint from both keys.
/// @return Success, or errc::crypto_failed if the peer key is rejected. Rejection wipes the destination.
/// @ingroup potassium_dh
std::expected<void, errc> agree_into(key_ref<private_key_tag> key, public_key_ref<x25519> peer, key_out<shared_secret_tag> out, std::nothrow_t const&) noexcept;
/// @brief Write raw X25519 shared material for a protocol key derivation step.
/// @param key Local X25519 private key.
/// @param peer Peer's encoded X25519 public key.
/// @param[out] out Destination for the raw shared material.
/// @pre The destination is disjoint from both keys.
/// @throws crypto_error If the peer key is rejected. Rejection wipes the destination.
/// @ingroup potassium_dh
void agree_into(key_ref<private_key_tag> key, public_key_ref<x25519> peer, key_out<shared_secret_tag> out);
}  // namespace potassium::dh

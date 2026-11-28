// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @brief Raw Diffie-Hellman key agreement.
export module potassium.dh;

export import potassium.core;
import std;

export namespace potassium::dh
{
/// X25519 algorithm identity.
struct x25519;
/// Confidential X25519 private key purpose.
struct private_key_tag;
/// Confidential X25519 raw shared material purpose.
struct shared_secret_tag;
}  // namespace potassium::dh

export namespace potassium
{
/// X25519 wire and key dimensions in bytes.
template <>
struct algorithm_traits<dh::x25519>
{
    static constexpr std::size_t public_key_size = 32;
    static constexpr std::size_t secret_key_size = 32;
    static constexpr std::size_t shared_secret_size = 32;
};

/// Size and generator for an X25519 private key.
template <>
struct key_traits<dh::private_key_tag>
{
    using generator = random_key_generator;
    static constexpr std::size_t size = algorithm_traits<dh::x25519>::secret_key_size;
};

/// Size of raw X25519 shared material.
template <>
struct key_traits<dh::shared_secret_tag>
{
    static constexpr std::size_t size = algorithm_traits<dh::x25519>::shared_secret_size;
};
}  // namespace potassium

export namespace potassium::dh
{
/// Writable destination for an encoded X25519 public key.
using public_key_out = std::span<std::byte, algorithm_traits<x25519>::public_key_size>;

/// Generate a fresh X25519 key pair directly in caller storage.
/// @pre The public and private destinations are disjoint.
std::expected<void, errc> generate_keypair_into(public_key_out pub, key_out<private_key_tag> key, std::nothrow_t const&) noexcept;
/// @overload
void generate_keypair_into(public_key_out pub, key_out<private_key_tag> key);

/// Derive the encoded public key matching a local private key.
/// @pre The public destination is disjoint from the private key.
std::expected<void, errc> public_key_into(key_ref<private_key_tag> key, public_key_out pub, std::nothrow_t const&) noexcept;
/// @overload
void public_key_into(key_ref<private_key_tag> key, public_key_out pub);

/// Write raw X25519 shared material for a protocol key derivation step.
/// @pre The destination is disjoint from both keys.
/// @note Rejection of a low-order peer key returns errc::crypto_failed and wipes the destination.
std::expected<void, errc> agree_into(key_ref<private_key_tag> key, public_key_ref<x25519> peer, key_out<shared_secret_tag> out, std::nothrow_t const&) noexcept;
/// @overload
void agree_into(key_ref<private_key_tag> key, public_key_ref<x25519> peer, key_out<shared_secret_tag> out);
}  // namespace potassium::dh

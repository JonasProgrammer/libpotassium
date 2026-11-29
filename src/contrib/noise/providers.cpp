// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.contrib.noise:providers;

export import :patterns;
import potassium.aead;
import potassium.dh;
import potassium.hash;
import potassium.kdf;
import std;

export namespace potassium::contrib::noise
{
/// @defgroup potassium_noise_suite Suites and providers
/// @ingroup potassium_noise
/// @brief Combine a pattern with interoperable cryptographic providers.
/// @details @ref protocol combines a pattern with DH, cipher, and hash providers.
/// Its default suite is `25519_ChaChaPoly_SHA256`.
/// Both peers must use the same wire name and algorithms.
/// Provider scratch must be usable after zeroing and may be reused across calls.
/// @{

/// Specialize for a DH algorithm with the required sizes and operations.
template <class A>
struct dh_traits;

/// Specialize for an AEAD construction with Noise nonce encoding.
template <class A>
struct cipher_traits;

/// Specialize for a digest and its matching HMAC-based HKDF.
template <class A>
struct hash_traits;
/// @}
}  // namespace potassium::contrib::noise

namespace potassium::contrib::noise::detail
{
/// @cond INTERNAL
constexpr bool valid_algorithm_name(std::string_view name) noexcept
{
    return !name.empty() && std::ranges::all_of(name, [](char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '/'; });
}

template <class Traits>
concept provider_traits = requires {
    typename Traits::scratch_type;
    sizeof(typename Traits::scratch_type);
    requires std::same_as<typename Traits::scratch_type, std::remove_cv_t<typename Traits::scratch_type>>;
    requires std::is_trivial_v<typename Traits::scratch_type>;
    requires std::is_nothrow_default_constructible_v<typename Traits::scratch_type>;
    requires valid_algorithm_name(std::string_view{Traits::wire_name});
};

template <class T, std::size_t N>
using fixed_bytes = std::span<T, N>;

using input_bytes = std::span<std::byte const>;
using output_bytes = std::span<std::byte>;
using input_spans = std::span<input_bytes const>;
using provider_result = std::expected<void, errc>;

constexpr std::string_view protocol_prefix = "Noise_";

template <std::size_t Size>
consteval auto make_protocol_name(std::array<std::string_view, 4> sections)
{
    std::array<char, Size> name{};
    auto out = std::ranges::copy(protocol_prefix, name.begin()).out;
    for (std::string_view section : sections)
    {
        if (out != name.begin() + protocol_prefix.size()) *out++ = '_';
        out = std::ranges::copy(section, out).out;
    }
    return name;
}

/// @endcond

/// Common operations behind the built-in SHA-256 and SHA-512 providers.
template <class HashAlgorithm, class KdfAlgorithm, std::size_t BlockSize>
struct sha_provider
{
    /// No persistent scratch is needed.
    struct scratch_type
    {
    };

    /// Digest length in bytes.
    static constexpr std::size_t digest_size = potassium::hash::hash_traits<HashAlgorithm>::digest_size;
    /// Hash compression block length in bytes.
    static constexpr std::size_t block_size = BlockSize;
    static_assert(kdf::hkdf_traits<KdfAlgorithm>::prk_size == digest_size);

    /// Hash the concatenated input spans into a disjoint digest buffer.
    static provider_result digest_into(scratch_type&, input_spans parts, fixed_bytes<std::byte, digest_size> out, std::nothrow_t const&) noexcept
    {
        if (parts.size() == 1)
        {
            potassium::hash::hash_into<HashAlgorithm>(parts.front(), out);
            return {};
        }
        potassium::hash::hasher<HashAlgorithm> digest;
        for (auto part : parts) digest.update(part);
        auto result = std::move(digest).finalize();
        std::ranges::copy(result.bytes(), out.begin());
        wipe(result.storage);
        return {};
    }

    /// Extract using the chaining key as salt, then expand with empty info.
    /// The output holds two or three consecutive digest-sized blocks.
    static provider_result hkdf_into(scratch_type&, fixed_bytes<std::byte const, digest_size> chaining_key, input_bytes input, output_bytes blocks, std::nothrow_t const&) noexcept
    {
        if (blocks.size() != 2 * digest_size && blocks.size() != 3 * digest_size) return std::unexpected(errc::crypto_failed);
        key_buffer_storage<kdf::prk_tag<KdfAlgorithm>> prk{for_overwrite};
        auto extracted = kdf::extract_into<KdfAlgorithm>(chaining_key, input, prk, std::nothrow);
        if (!extracted) return extracted;
        return kdf::expand_into<KdfAlgorithm>(prk, std::span<char const>{}, blocks, std::nothrow);
    }
};
}  // namespace potassium::contrib::noise::detail

export namespace potassium::contrib::noise
{
/// @addtogroup potassium_noise_suite
/// @{

/// Noise's 25519 Diffie-Hellman functions.
template <>
struct dh_traits<potassium::dh::x25519>
{
    /// Raw X25519 needs no persistent scratch space.
    struct scratch_type
    {
    };

    /// Canonical protocol name section.
    static constexpr std::string_view wire_name = "25519";
    /// Encoded public key length in bytes.
    static constexpr std::size_t public_key_size = algorithm_traits<potassium::dh::x25519>::public_key_size;
    /// Encoded private key length in bytes.
    static constexpr std::size_t private_key_size = algorithm_traits<potassium::dh::x25519>::secret_key_size;
    /// Raw DH output length in bytes.
    static constexpr std::size_t shared_secret_size = algorithm_traits<potassium::dh::x25519>::shared_secret_size;

    /// Write a fresh public and private key pair into the supplied destinations.
    static std::expected<void, errc> generate_into(scratch_type&, std::span<std::byte, public_key_size> public_out, std::span<std::byte, private_key_size> private_out, std::nothrow_t const&) noexcept
    {
        return potassium::dh::generate_keypair_into(public_out, key_out<potassium::dh::private_key_tag>{private_out}, std::nothrow);
    }

    /// Write the raw DH result for subsequent key derivation.
    static std::expected<void, errc> agree_into(scratch_type&,
                                                std::span<std::byte const, private_key_size> private_key,
                                                std::span<std::byte const, public_key_size> peer_public,
                                                std::span<std::byte, shared_secret_size> shared_out,
                                                std::nothrow_t const&) noexcept
    {
        return potassium::dh::agree_into(
                key_ref<potassium::dh::private_key_tag>{private_key}, public_key_ref<potassium::dh::x25519>{peer_public}, key_out<potassium::dh::shared_secret_tag>{shared_out}, std::nothrow);
    }
};

/// Noise's ChaChaPoly cipher functions.
template <>
struct cipher_traits<potassium::aead::chacha20poly1305_ietf>
{
    /// ChaChaPoly needs no persistent scratch space.
    struct scratch_type
    {
    };

    /// Canonical protocol name section.
    static constexpr std::string_view wire_name = "ChaChaPoly";
    /// Cipher key length in bytes.
    static constexpr std::size_t key_size = algorithm_traits<potassium::aead::chacha20poly1305_ietf>::key_size;
    /// Authentication tag length in bytes.
    static constexpr std::size_t tag_size = algorithm_traits<potassium::aead::chacha20poly1305_ietf>::mac_size;

    /// Encrypt a record under the supplied Noise nonce.
    static std::expected<void, errc> seal_into(scratch_type&,
                                               std::span<std::byte const, key_size> key,
                                               std::uint64_t counter,
                                               std::span<std::byte const> ad,
                                               std::span<std::byte const> plaintext,
                                               std::span<std::byte> out,
                                               std::nothrow_t const&) noexcept
    {
        auto nonce = make_nonce(counter);
        return potassium::aead::seal_into(key_ref<algorithm>{key}, plaintext, ad, out, nonce_ref<algorithm>{nonce}, std::nothrow);
    }

    /// Authenticate and decrypt a record under the supplied Noise nonce.
    static std::expected<void, errc> open_into(scratch_type&,
                                               std::span<std::byte const, key_size> key,
                                               std::uint64_t counter,
                                               std::span<std::byte const> ad,
                                               std::span<std::byte const> ciphertext,
                                               std::span<std::byte> out,
                                               std::nothrow_t const&) noexcept
    {
        auto nonce = make_nonce(counter);
        return potassium::aead::open_into(key_ref<algorithm>{key}, ciphertext, ad, out, nonce_ref<algorithm>{nonce}, std::nothrow);
    }

private:
    using algorithm = potassium::aead::chacha20poly1305_ietf;

    static auto make_nonce(std::uint64_t counter) noexcept -> std::array<std::byte, algorithm_traits<algorithm>::nonce_size>
    {
        std::array<std::byte, algorithm_traits<algorithm>::nonce_size> nonce{};
        for (std::size_t index = 4; index < nonce.size(); ++index)
        {
            nonce[index] = static_cast<std::byte>(counter & 0xff);
            counter >>= 8;
        }
        return nonce;
    }
};

/// Noise's SHA256 hash and key derivation functions.
template <>
struct hash_traits<potassium::hash::sha256> : detail::sha_provider<potassium::hash::sha256, kdf::hkdf_sha256, 64>
{
    /// Canonical protocol name section.
    static constexpr std::string_view wire_name = "SHA256";
};

/// Noise's SHA512 hash and key derivation functions.
template <>
struct hash_traits<potassium::hash::sha512> : detail::sha_provider<potassium::hash::sha512, kdf::hkdf_sha512, 128>
{
    /// Canonical protocol name section.
    static constexpr std::string_view wire_name = "SHA512";
};

/// A provider whose encoded public key and raw DH output have the same length of at least 32 bytes.
/// @pre Scratch must support initialization and reuse after its bytes are cleared.
template <class A>
concept DhFunction = detail::provider_traits<dh_traits<A>> && requires(typename dh_traits<A>::scratch_type& scratch,
                                                                       std::span<std::byte, dh_traits<A>::public_key_size> public_out,
                                                                       std::span<std::byte, dh_traits<A>::private_key_size> private_out,
                                                                       std::span<std::byte, dh_traits<A>::shared_secret_size> shared_out) {
    requires(dh_traits<A>::public_key_size >= 32);
    requires(dh_traits<A>::public_key_size == dh_traits<A>::shared_secret_size);
    requires(dh_traits<A>::private_key_size > 0);
    { dh_traits<A>::generate_into(scratch, std::span{public_out}, std::span{private_out}, std::nothrow) } noexcept -> std::same_as<detail::provider_result>;
    {
        dh_traits<A>::agree_into(scratch,
                                 std::span<std::byte const, dh_traits<A>::private_key_size>{private_out},
                                 std::span<std::byte const, dh_traits<A>::public_key_size>{public_out},
                                 std::span{shared_out},
                                 std::nothrow)
    } noexcept -> std::same_as<detail::provider_result>;
};

/// A provider for a 32-byte cipher key and a 16-byte authentication tag.
/// @pre Scratch must support initialization and reuse after its bytes are cleared.
template <class A>
concept CipherFunction =
        detail::provider_traits<cipher_traits<A>> &&
        requires(typename cipher_traits<A>::scratch_type& scratch, std::span<std::byte const, 32> key, std::uint64_t counter, detail::input_bytes input, detail::output_bytes out) {
            requires(cipher_traits<A>::key_size == 32);
            requires(cipher_traits<A>::tag_size == 16);
            {
                cipher_traits<A>::seal_into(scratch, std::span{key}, std::uint64_t{counter}, detail::input_bytes{}, detail::input_bytes{input}, detail::output_bytes{out}, std::nothrow)
            } noexcept -> std::same_as<detail::provider_result>;
            {
                cipher_traits<A>::open_into(scratch, std::span{key}, std::uint64_t{counter}, detail::input_bytes{}, detail::input_bytes{input}, detail::output_bytes{out}, std::nothrow)
            } noexcept -> std::same_as<detail::provider_result>;
        };

/// A provider for a 32- or 64-byte digest and that hash's HMAC-based HKDF.
/// @pre Scratch must support initialization and reuse after its bytes are cleared.
template <class A>
concept HashFunction = detail::provider_traits<hash_traits<A>> && requires(typename hash_traits<A>::scratch_type& scratch,
                                                                           detail::input_spans parts,
                                                                           std::span<std::byte const, hash_traits<A>::digest_size> chaining_key,
                                                                           detail::input_bytes input,
                                                                           std::span<std::byte, hash_traits<A>::digest_size> digest,
                                                                           detail::output_bytes blocks) {
    requires(hash_traits<A>::digest_size == 32 || hash_traits<A>::digest_size == 64);
    requires(hash_traits<A>::block_size >= hash_traits<A>::digest_size);
    { hash_traits<A>::digest_into(scratch, detail::input_spans{parts}, std::span{digest}, std::nothrow) } noexcept -> std::same_as<detail::provider_result>;
    { hash_traits<A>::hkdf_into(scratch, std::span{chaining_key}, detail::input_bytes{input}, detail::output_bytes{blocks}, std::nothrow) } noexcept -> std::same_as<detail::provider_result>;
};

/// Combine a validated pattern with the algorithms bound into its transcript.
/// @tparam Pattern Pattern tag such as `xx`.
/// @tparam Dh Diffie-Hellman algorithm tag.
/// @tparam Cipher Authenticated encryption algorithm tag.
/// @tparam Hash Digest algorithm tag.
template <valid_pattern Pattern, DhFunction Dh = potassium::dh::x25519, CipherFunction Cipher = potassium::aead::chacha20poly1305_ietf, HashFunction Hash = potassium::hash::sha256>
struct protocol
{
    /// Selected pattern tag.
    using pattern = Pattern;
    /// Alias for the selected pattern tag.
    using pattern_type = Pattern;
    /// Compile-time definition of the pattern.
    using definition = typename pattern_traits<Pattern>::definition;
    /// Selected Diffie-Hellman algorithm tag.
    using dh_algorithm = Dh;
    /// Selected AEAD algorithm tag.
    using cipher_algorithm = Cipher;
    /// Selected digest algorithm tag.
    using hash_algorithm = Hash;
    /// Diffie-Hellman provider.
    using dh = dh_traits<Dh>;
    /// AEAD provider.
    using cipher = cipher_traits<Cipher>;
    /// Digest and HKDF provider.
    using hash = hash_traits<Hash>;

private:
    static constexpr std::array name_sections{definition::name, std::string_view{dh::wire_name}, std::string_view{cipher::wire_name}, std::string_view{hash::wire_name}};
    static constexpr std::size_t name_size =
            detail::protocol_prefix.size() + name_sections.size() - 1 + name_sections[0].size() + name_sections[1].size() + name_sections[2].size() + name_sections[3].size();
    static_assert(name_size <= 255, "The Noise protocol name exceeds 255 bytes");
    static constexpr auto name_storage = detail::make_protocol_name<name_size>(name_sections);

public:
    /// Exact ASCII bytes used to initialize the transcript, excluding a terminating NUL.
    static constexpr std::string_view name{name_storage.data(), name_storage.size()};
};

/// @}
}  // namespace potassium::contrib::noise

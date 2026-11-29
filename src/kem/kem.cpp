// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>

/// @brief X-Wing key encapsulation.
/// @see @ref potassium_kem
export module potassium.kem;

export import potassium.core;
import std;

/// @defgroup potassium_kem Key encapsulation (X-Wing)
/// @brief Establish a shared secret for the holder of a public encapsulation key.
///
/// The recipient publishes the public encapsulation key and keeps the matching decapsulation key private.
/// The sender encapsulates a fresh shared secret to this public key and sends the resulting ciphertext.
/// The recipient decapsulates the ciphertext with the private key to obtain the shared secret.
/// X-Wing can produce a fallback secret for invalid ciphertexts, so decapsulation success alone does not confirm the peer shares the same secret.

export namespace potassium::kem
{
/// @addtogroup potassium_kem
/// @{

/// @struct potassium::kem::xwing
/// @brief X-Wing key encapsulation algorithm tag.
struct xwing;
/// @struct potassium::kem::decapsulation_key_tag
/// @brief Confidential decapsulation key purpose.
struct decapsulation_key_tag;
/// @struct potassium::kem::seed_tag
/// @brief Confidential key-pair seed purpose.
struct seed_tag;
/// @struct potassium::kem::shared_secret_tag
/// @brief Confidential shared secret purpose.
struct shared_secret_tag;
/// @}
}  // namespace potassium::kem

export namespace potassium
{
/// Encoded key and ciphertext dimensions for X-Wing.
template <>
struct algorithm_traits<kem::xwing>
{
    /// Encoded encapsulation key length in bytes.
    static constexpr std::size_t public_key_size = crypto_kem_PUBLICKEYBYTES;
    /// Encoded decapsulation key length in bytes.
    static constexpr std::size_t secret_key_size = crypto_kem_SECRETKEYBYTES;
    /// Key-pair seed length in bytes.
    static constexpr std::size_t seed_size = crypto_kem_SEEDBYTES;
    /// Encapsulation ciphertext length in bytes.
    static constexpr std::size_t ciphertext_size = crypto_kem_CIPHERTEXTBYTES;
    /// Shared secret length in bytes.
    static constexpr std::size_t shared_secret_size = crypto_kem_SHAREDSECRETBYTES;
};

/// Storage extent for a private X-Wing decapsulation key.
template <>
struct key_traits<kem::decapsulation_key_tag>
{
    /// Decapsulation key length in bytes.
    static constexpr std::size_t size = algorithm_traits<kem::xwing>::secret_key_size;
};

/// Storage extent and random generator for an X-Wing seed.
template <>
struct key_traits<kem::seed_tag>
{
    /// Generator for a fresh seed.
    using generator = random_key_generator;
    /// Seed length in bytes.
    static constexpr std::size_t size = algorithm_traits<kem::xwing>::seed_size;
};

/// Storage extent for a shared X-Wing secret.
template <>
struct key_traits<kem::shared_secret_tag>
{
    /// Shared secret length in bytes.
    static constexpr std::size_t size = algorithm_traits<kem::xwing>::shared_secret_size;
};
}  // namespace potassium

/// @brief X-Wing key generation, encapsulation, and decapsulation.
/// @see @ref potassium_kem
export namespace potassium::kem
{
/// @addtogroup potassium_kem
/// @{

/// Borrowed public encapsulation key.
using encapsulation_key_ref = public_key_ref<xwing>;
/// Borrowed private decapsulation key.
using decapsulation_key_ref = key_ref<decapsulation_key_tag>;

/// Public encapsulation key and guarded decapsulation key.
struct keypair
{
    /// Publishable encapsulation key.
    potassium::public_key<xwing> public_key;
    /// Private decapsulation key in guarded memory.
    potassium::secret_key<decapsulation_key_tag> secret_key;

    /// Generate a random key pair directly in its final storage.
    /// @throws std::bad_alloc If allocation fails.
    /// @throws crypto_error If key generation fails.
    keypair();

    /// Allocate storage for a key pair to populate later.
    /// @pre Populate both halves with a matching pair before use.
    /// @throws std::bad_alloc If allocation fails.
    explicit keypair(for_overwrite_t);
};

/// Copyable public X-Wing ciphertext.
struct ciphertext_buffer
{
    /// Ciphertext bytes in transmission order.
    std::array<std::byte, algorithm_traits<xwing>::ciphertext_size> storage{};

    /// @return Writable bytes for importing ciphertext from the wire.
    constexpr std::span<std::byte, algorithm_traits<xwing>::ciphertext_size> bytes() & noexcept { return storage; }

    /// @return Read-only ciphertext bytes.
    constexpr std::span<std::byte const, algorithm_traits<xwing>::ciphertext_size> bytes() const& noexcept { return storage; }

    /// Borrowing requires a live lvalue owner.
    std::span<std::byte const, algorithm_traits<xwing>::ciphertext_size> bytes() const&& = delete;
};

/// X-Wing ciphertext and the associated guarded shared secret.
struct encapsulation
{
    /// Public ciphertext to send to the recipient.
    ciphertext_buffer ciphertext;
    /// Derived shared secret in guarded memory.
    secret_key<shared_secret_tag> shared_secret;
};

/// @brief Generate a random key pair into the caller's storage.
/// @param[out] pub Generated public encapsulation key.
/// @param[out] secret Generated private decapsulation key.
/// @pre The destinations are disjoint.
/// @note On cryptographic failure, the private decapsulation key destination is wiped.
/// @return Success, or @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<xwing>& pub, key_out<decapsulation_key_tag> secret, std::nothrow_t) noexcept;

/// @brief Generate a random key pair into the caller's storage.
/// @param[out] pub Generated public encapsulation key.
/// @param[out] secret Generated private decapsulation key.
/// @pre The destinations are disjoint.
/// @note On cryptographic failure, the private decapsulation key destination is wiped.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<xwing>& pub, key_out<decapsulation_key_tag> secret);

/// @brief Derive a key pair deterministically from a confidential seed into the caller's storage.
/// @param[out] pub Generated public encapsulation key.
/// @param[out] secret Generated private decapsulation key.
/// @param seed Confidential seed that determines the key pair.
/// @pre The destinations are disjoint from one another and from the seed.
/// @note On cryptographic failure, the private decapsulation key destination is wiped.
/// @return Success, or @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<xwing>& pub, key_out<decapsulation_key_tag> secret, key_ref<seed_tag> seed, std::nothrow_t) noexcept;

/// @brief Derive a key pair deterministically from a confidential seed into the caller's storage.
/// @param[out] pub Generated public encapsulation key.
/// @param[out] secret Generated private decapsulation key.
/// @param seed Confidential seed that determines the key pair.
/// @pre The destinations are disjoint from one another and from the seed.
/// @note On cryptographic failure, the private decapsulation key destination is wiped.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<xwing>& pub, key_out<decapsulation_key_tag> secret, key_ref<seed_tag> seed);

/// @brief Generate a random key pair with a guarded decapsulation key.
/// @return The generated key pair, or @c errc::crypto_failed if key generation fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<keypair, errc> generate_keypair(std::nothrow_t) noexcept;

/// @brief Generate a random key pair with a guarded decapsulation key.
/// @return The generated key pair.
/// @throws crypto_error If key generation fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
keypair generate_keypair();

/// @brief Derive a guarded key pair deterministically from a confidential seed.
/// @param seed Confidential seed that determines the key pair.
/// @return The generated key pair, or @c errc::crypto_failed if key generation fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<keypair, errc> generate_keypair(key_ref<seed_tag> seed, std::nothrow_t) noexcept;

/// @brief Derive a guarded key pair deterministically from a confidential seed.
/// @param seed Confidential seed that determines the key pair.
/// @return The generated key pair.
/// @throws crypto_error If key generation fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
keypair generate_keypair(key_ref<seed_tag> seed);

/// @brief Encapsulate a fresh shared secret into the caller's storage.
/// @param key The recipient's public encapsulation key.
/// @param[out] ciphertext Public ciphertext to send to the recipient.
/// @param[out] shared_secret Destination for the confidential shared secret.
/// @pre The destinations are disjoint from one another and from the public key.
/// @note Cryptographic failure wipes the shared secret destination.
/// @return Success, or @c errc::crypto_failed if encapsulation fails.
std::expected<void, errc> encapsulate_into(encapsulation_key_ref key, ciphertext_buffer& ciphertext, key_out<shared_secret_tag> shared_secret, std::nothrow_t) noexcept;

/// @brief Encapsulate a fresh shared secret into the caller's storage.
/// @param key The recipient's public encapsulation key.
/// @param[out] ciphertext Public ciphertext to send to the recipient.
/// @param[out] shared_secret Destination for the confidential shared secret.
/// @pre The destinations are disjoint from one another and from the public key.
/// @note Cryptographic failure wipes the shared secret destination.
/// @throws crypto_error If encapsulation fails.
void encapsulate_into(encapsulation_key_ref key, ciphertext_buffer& ciphertext, key_out<shared_secret_tag> shared_secret);

/// @brief Encapsulate a fresh guarded shared secret for the recipient public key.
/// @param key The recipient's public encapsulation key.
/// @return The ciphertext and a guarded shared secret, or @c errc::crypto_failed if encapsulation fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<encapsulation, errc> encapsulate(encapsulation_key_ref key, std::nothrow_t) noexcept;

/// @brief Encapsulate a fresh guarded shared secret for the recipient public key.
/// @param key The recipient's public encapsulation key.
/// @return The ciphertext and a guarded shared secret.
/// @throws crypto_error If encapsulation fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
encapsulation encapsulate(encapsulation_key_ref key);

/// @brief Decapsulate into the caller's storage, preserving X-Wing's implicit rejection behavior.
/// @param key The recipient's private decapsulation key.
/// @param ciphertext The received X-Wing ciphertext.
/// @param[out] shared_secret Destination for the confidential shared secret.
/// @pre The destination is disjoint from all inputs.
/// @note Invalid ciphertext length or backend failure wipes the destination.
/// @note Some invalid ciphertexts yield a fallback secret and report success.
/// @return Success, or @c errc::crypto_failed if the ciphertext length is invalid or decapsulation reports an error.
std::expected<void, errc> decapsulate_into(decapsulation_key_ref key, std::span<std::byte const> ciphertext, key_out<shared_secret_tag> shared_secret, std::nothrow_t) noexcept;

/// @brief Decapsulate into the caller's storage, preserving X-Wing's implicit rejection behavior.
/// @param key The recipient's private decapsulation key.
/// @param ciphertext The received X-Wing ciphertext.
/// @param[out] shared_secret Destination for the confidential shared secret.
/// @pre The destination is disjoint from all inputs.
/// @note Invalid ciphertext length or backend failure wipes the destination.
/// @note Some invalid ciphertexts yield a fallback secret and report success.
/// @throws crypto_error If the ciphertext length is invalid or decapsulation reports an error.
void decapsulate_into(decapsulation_key_ref key, std::span<std::byte const> ciphertext, key_out<shared_secret_tag> shared_secret);

/// @brief Return the decapsulated secret in guarded storage.
/// @param key The recipient's private decapsulation key.
/// @param ciphertext The received X-Wing ciphertext.
/// @note Some invalid ciphertexts yield a fallback secret and report success.
/// @return The decapsulated secret in guarded storage, or @c errc::crypto_failed if the ciphertext length is invalid or decapsulation reports an error.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<secret_key<shared_secret_tag>, errc> decapsulate(decapsulation_key_ref key, std::span<std::byte const> ciphertext, std::nothrow_t) noexcept;

/// @brief Return the decapsulated secret in guarded storage.
/// @param key The recipient's private decapsulation key.
/// @param ciphertext The received X-Wing ciphertext.
/// @note Some invalid ciphertexts yield a fallback secret and report success.
/// @return The decapsulated secret in guarded storage.
/// @throws crypto_error If the ciphertext length is invalid or decapsulation reports an error.
/// @throws std::bad_alloc If required storage cannot be allocated.
secret_key<shared_secret_tag> decapsulate(decapsulation_key_ref key, std::span<std::byte const> ciphertext);
/// @}
}  // namespace potassium::kem

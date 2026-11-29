// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>

/// @brief Public-key authenticated encryption.
/// Browse the @ref potassium_box "Box topics" by operation and algorithm.
/// @see @ref potassium_box
export module potassium.box;
export import potassium.core;
import std;

/// @defgroup potassium_box Box
/// @brief Import @c potassium.box to encrypt with public and private keys.
///
/// For messages between known peers, seal with the sender's private key and the recipient's public key.
/// Open with the recipient's private key and the sender's public key.
/// Establish the peer's identity before using its public key.
/// Either participant can create valid ciphertext, and compromise of a static private key exposes past messages.
///
/// Use a generated nonce or coordinate unique nonces across both directions because both participants derive the same shared key.
/// Keep the nonce alongside the ciphertext so the recipient can open it.
/// Derive a shared key once with @c precompute to exchange multiple messages without repeating the key agreement.
///
/// Use an anonymous sealed box when only the recipient's key is available.
/// Anyone with that public key can create a valid sealed box.
///
/// Pass @c std::nothrow as the final argument to receive a @c std::expected result.
/// Overloads without this argument throw on failure.

/// @defgroup potassium_box_keypairs Key-pair generation
/// @ingroup potassium_box
/// @brief Generate an owning key pair with @c generate_keypair or write to existing key storage with @c generate_keypair_into.
/// Use a confidential seed for deterministic generation.
/// The same seed can recreate the private key.

/// @defgroup potassium_box_xsalsa Curve25519 with XSalsa20-Poly1305
/// @ingroup potassium_box
/// @brief This is the default Box algorithm.

/// @defgroup potassium_box_xsalsa_keys Keys and shared-key derivation
/// @ingroup potassium_box_xsalsa
/// @brief Derive a pairwise key from the local private key and the peer's public key.
/// The resulting shared key is confidential and can be used for both sealing and opening.

/// @defgroup potassium_box_xsalsa_combined Combined messages with local and peer keys
/// @ingroup potassium_box_xsalsa
/// @brief Combined ciphertext is the authentication tag followed by the encrypted message.
/// Use @c seal_into or @c open_into to supply the output buffer.

/// @defgroup potassium_box_xsalsa_combined_precomputed Combined messages with a shared key
/// @ingroup potassium_box_xsalsa
/// @brief Supply a key derived by @c precompute in place of the local private and peer public keys.
/// The output is compatible with the corresponding combined operation that takes the local and peer keys.

/// @defgroup potassium_box_xsalsa_detached Detached messages with local and peer keys
/// @ingroup potassium_box_xsalsa
/// @brief Detached ciphertext is the same length as the plaintext.
/// Keep its separate message authentication code (MAC) and the nonce to open it.

/// @defgroup potassium_box_xsalsa_detached_precomputed Detached messages with a shared key
/// @ingroup potassium_box_xsalsa
/// @brief Supply a key derived by @c precompute in place of the local private and peer public keys.
/// The ciphertext and MAC are compatible with the corresponding detached operation that takes the local and peer keys.

/// @defgroup potassium_box_xsalsa_anonymous Anonymous sealed boxes
/// @ingroup potassium_box_xsalsa
/// @brief Seal with the recipient's public key and open with the recipient's matching public and private keys.
/// The sealed box contains an ephemeral public key, the MAC, and the encrypted message.
/// The nonce is implicit.

/// @defgroup potassium_box_xchacha Curve25519 with XChaCha20-Poly1305
/// @ingroup potassium_box
/// @brief Use the matching XChaCha20-Poly1305 Box variant on both peers.

/// @defgroup potassium_box_xchacha_keys Keys and shared-key derivation
/// @ingroup potassium_box_xchacha
/// @brief Derive a pairwise key from the local private key and the peer's public key.
/// The resulting shared key is confidential and can be used for both sealing and opening.

/// @defgroup potassium_box_xchacha_combined Combined messages with local and peer keys
/// @ingroup potassium_box_xchacha
/// @brief Combined ciphertext is the authentication tag followed by the encrypted message.
/// Use @c seal_into or @c open_into to supply the output buffer.

/// @defgroup potassium_box_xchacha_combined_precomputed Combined messages with a shared key
/// @ingroup potassium_box_xchacha
/// @brief Supply a key derived by @c precompute in place of the local private and peer public keys.
/// The output is compatible with the corresponding combined operation that takes the local and peer keys.

/// @defgroup potassium_box_xchacha_detached Detached messages with local and peer keys
/// @ingroup potassium_box_xchacha
/// @brief Detached ciphertext is the same length as the plaintext.
/// Keep its separate message authentication code (MAC) and the nonce to open it.

/// @defgroup potassium_box_xchacha_detached_precomputed Detached messages with a shared key
/// @ingroup potassium_box_xchacha
/// @brief Supply a key derived by @c precompute in place of the local private and peer public keys.
/// The ciphertext and MAC are compatible with the corresponding detached operation that takes the local and peer keys.

/// @defgroup potassium_box_xchacha_anonymous Anonymous sealed boxes
/// @ingroup potassium_box_xchacha
/// @brief Seal with the recipient's public key and open with the recipient's matching public and private keys.
/// The sealed box contains an ephemeral public key, the MAC, and the encrypted message.
/// The nonce is implicit.

/// @brief Public-key authenticated encryption.
/// Browse the @ref potassium_box "Box topics" by operation and algorithm.
/// @see @ref potassium_box
export namespace potassium::box
{

/// @struct potassium::box::curve25519xsalsa20poly1305
/// @brief Curve25519 with XSalsa20-Poly1305.
/// @ingroup potassium_box_xsalsa
struct curve25519xsalsa20poly1305;

/// @struct potassium::box::curve25519xchacha20poly1305
/// @brief Curve25519 with XChaCha20-Poly1305.
/// @ingroup potassium_box_xchacha
struct curve25519xchacha20poly1305;

/// Default algorithm for key-pair generation.
/// @ingroup potassium_box
using box_default = curve25519xsalsa20poly1305;

/// Confidential local key used in key agreement.
/// @ingroup potassium_box_keypairs
template <class A>
struct private_key_tag;

/// Confidential seed used for deterministic key-pair generation.
/// @ingroup potassium_box_keypairs
template <class A>
struct seed_tag;

/// Confidential pairwise key derived by precompute.
/// @ingroup potassium_box_keypairs
template <class A>
struct precomputed_key_tag;

/// Result of sealing with a generated nonce.
/// @tparam A Box algorithm used to seal the message.
/// @ingroup potassium_box
template <class A>
struct seal_result
{
    /// Authentication tag followed by encrypted message bytes.
    std::vector<std::byte> ciphertext;
    /// Nonce required to authenticate and decrypt the ciphertext.
    nonce_buffer<A> nonce;
};

/// @brief Local identity for sender-authenticated encryption.
/// @tparam A Box algorithm.
/// @ingroup potassium_box_keypairs
template <class A>
struct keypair
{
    /// Public key to distribute to peers.
    potassium::public_key<A> public_key;
    /// Local private key in guarded storage.
    potassium::secret_key<private_key_tag<A>> secret_key;

    /// Generate a matching pair directly in its final storage.
    keypair()
        requires std::default_initializable<typename key_traits<keypair>::generator> && KeyPairGenerator<typename key_traits<keypair>::generator, A>
        : keypair(typename key_traits<keypair>::generator{})
    {
    }

    /// @brief Generate both halves directly in their final storage.
    /// @param generate Generator that fills both destinations with a matching pair.
    /// Any exception from the generator propagates.
    template <KeyPairGenerator<A> G>
    explicit keypair(G&& generate)
        : keypair(for_overwrite)
    {
        std::forward<G>(generate)(public_key, secret_key.writable_bytes());
    }

    /// @brief Create all-zero key storage.
    /// @warning Both halves contain publicly known all-zero bytes.
    explicit keypair(zero_t)
        : public_key{}
        , secret_key(zero)
    {
    }

    /// @brief Create storage to populate with an existing or derived key pair.
    /// @pre Populate both halves with a matching pair before cryptographic use.
    explicit keypair(for_overwrite_t)
        : secret_key(for_overwrite)
    {
    }

    /// @brief Adopt a pair from existing owners.
    /// @param pub Matching public key to copy.
    /// @param secret Guarded private key to move.
    /// @pre The public key corresponds to the private key.
    keypair(potassium::public_key<A> pub, potassium::secret_key<private_key_tag<A>>&& secret) noexcept
        : public_key(pub)
        , secret_key(std::move(secret))
    {
    }
};

}  // namespace potassium::box

export namespace potassium
{

/// Byte dimensions and plaintext limit for @ref box::curve25519xsalsa20poly1305.
/// @ingroup potassium_box_xsalsa
template <>
struct algorithm_traits<box::curve25519xsalsa20poly1305>
{
    /// Encoded public key length in bytes.
    static constexpr std::size_t public_key_size = crypto_box_PUBLICKEYBYTES;
    /// Local private key length in bytes.
    static constexpr std::size_t secret_key_size = crypto_box_SECRETKEYBYTES;
    /// Key-pair seed length in bytes.
    static constexpr std::size_t seed_size = crypto_box_SEEDBYTES;
    /// Shared key length in bytes.
    static constexpr std::size_t precomputed_key_size = crypto_box_BEFORENMBYTES;
    /// Nonce length in bytes.
    static constexpr std::size_t nonce_size = crypto_box_NONCEBYTES;
    /// Authentication tag length in bytes.
    static constexpr std::size_t mac_size = crypto_box_MACBYTES;
    /// Extra bytes in an anonymous sealed box.
    static constexpr std::size_t sealed_overhead = crypto_box_SEALBYTES;
    /// Maximum plaintext length in bytes.
    static constexpr std::size_t messagebytes_max = crypto_box_MESSAGEBYTES_MAX;
};

/// Byte dimensions and plaintext limit for @ref box::curve25519xchacha20poly1305.
/// @ingroup potassium_box_xchacha
template <>
struct algorithm_traits<box::curve25519xchacha20poly1305>
{
    /// Encoded public key length in bytes.
    static constexpr std::size_t public_key_size = crypto_box_curve25519xchacha20poly1305_PUBLICKEYBYTES;
    /// Local private key length in bytes.
    static constexpr std::size_t secret_key_size = crypto_box_curve25519xchacha20poly1305_SECRETKEYBYTES;
    /// Key-pair seed length in bytes.
    static constexpr std::size_t seed_size = crypto_box_curve25519xchacha20poly1305_SEEDBYTES;
    /// Shared key length in bytes.
    static constexpr std::size_t precomputed_key_size = crypto_box_curve25519xchacha20poly1305_BEFORENMBYTES;
    /// Nonce length in bytes.
    static constexpr std::size_t nonce_size = crypto_box_curve25519xchacha20poly1305_NONCEBYTES;
    /// Authentication tag length in bytes.
    static constexpr std::size_t mac_size = crypto_box_curve25519xchacha20poly1305_MACBYTES;
    /// Extra bytes in an anonymous sealed box.
    static constexpr std::size_t sealed_overhead = crypto_box_curve25519xchacha20poly1305_SEALBYTES;
    /// Maximum plaintext length in bytes.
    static constexpr std::size_t messagebytes_max = crypto_box_curve25519xchacha20poly1305_MESSAGEBYTES_MAX;
};

/// Storage extent for a local private key.
/// @ingroup potassium_box_keypairs
template <class A>
struct key_traits<box::private_key_tag<A>>
{
    /// Default generator for this key purpose.
    using generator = random_key_generator;

    /// Confidential key length in bytes.
    static constexpr std::size_t size = algorithm_traits<A>::secret_key_size;
};

/// Confidential key-pair seed.
/// @ingroup potassium_box_keypairs
template <class A>
struct key_traits<box::seed_tag<A>>
{
    /// Generator for a fresh seed.
    using generator = random_key_generator;
    /// Seed length in bytes.
    static constexpr std::size_t size = algorithm_traits<A>::seed_size;
};

/// Storage extent for a shared key.
/// @ingroup potassium_box_keypairs
template <class A>
struct key_traits<box::precomputed_key_tag<A>>
{
    /// Confidential key length in bytes.
    static constexpr std::size_t size = algorithm_traits<A>::precomputed_key_size;
};
}  // namespace potassium

export namespace potassium::box
{

/// @addtogroup potassium_box_xsalsa_keys
/// @{

/// Borrowed local private key.
using xsalsa_private_ref = key_ref<private_key_tag<curve25519xsalsa20poly1305>>;
/// Borrowed shared key for a peer.
using xsalsa_precomputed_ref = key_ref<precomputed_key_tag<curve25519xsalsa20poly1305>>;

/// @brief Derive the shared key into caller-owned storage (reports errors).
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @param[out] out Destination for the confidential shared key.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The output is disjoint from the input keys.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the backend rejects the peer key.
std::expected<void, errc> precompute_into(xsalsa_private_ref key,
                                          public_key_ref<curve25519xsalsa20poly1305> peer,
                                          key_out<precomputed_key_tag<curve25519xsalsa20poly1305>> out,
                                          std::nothrow_t) noexcept;
/// @brief Derive the shared key into caller-owned storage.
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @param[out] out Destination for the confidential shared key.
/// @pre The output is disjoint from the input keys.
/// @throws crypto_error If the backend rejects the peer key.
void precompute_into(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, key_out<precomputed_key_tag<curve25519xsalsa20poly1305>> out);

/// @brief Generate a random key pair into caller storage (reports errors).
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Private key bytes. The caller protects and wipes this storage.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @ingroup potassium_box_keypairs
/// @pre The destinations are disjoint.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<curve25519xsalsa20poly1305>& pub, std::span<std::byte, 32> secret, std::nothrow_t tag) noexcept;

/// @brief Generate a random key pair into caller storage.
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Private key bytes. The caller protects and wipes this storage.
/// @ingroup potassium_box_keypairs
/// @pre The destinations are disjoint.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<curve25519xsalsa20poly1305>& pub, std::span<std::byte, 32> secret);

/// @brief Derive a guarded shared key for repeated communication (reports errors).
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Shared key usable for sealing and opening.
/// The error is @c errc::crypto_failed if the backend rejects the peer key.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secret_key<precomputed_key_tag<curve25519xsalsa20poly1305>>, errc> precompute(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, std::nothrow_t tag) noexcept;

/// @brief Derive a guarded shared key for repeated communication.
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @return Shared key usable for sealing and opening.
/// @throws crypto_error If the backend rejects the peer key.
/// @throws std::bad_alloc If allocation fails.
secret_key<precomputed_key_tag<curve25519xsalsa20poly1305>> precompute(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer);

/// @}

/// @addtogroup potassium_box_xsalsa_combined
/// @{

/// @brief Encrypt in combined format into caller storage with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @throws crypto_error If encryption fails.
void seal_into(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, std::span<std::byte const> plaintext, std::span<std::byte> out, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in combined format into caller storage with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if encryption fails.
std::expected<void, errc> seal_into(xsalsa_private_ref key,
                                    public_key_ref<curve25519xsalsa20poly1305> peer,
                                    std::span<std::byte const> plaintext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xsalsa20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into caller storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
void open_into(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, std::span<std::byte const> ciphertext, std::span<std::byte> out, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into caller storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
std::expected<void, errc> open_into(xsalsa_private_ref key,
                                    public_key_ref<curve25519xsalsa20poly1305> peer,
                                    std::span<std::byte const> ciphertext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xsalsa20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format into caller storage with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] nonce_buffer<curve25519xsalsa20poly1305> seal_into(xsalsa_private_ref key,
                                                                                                            public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                                            std::span<std::byte const> plaintext,
                                                                                                            std::span<std::byte> out);

/// @brief Encrypt in combined format into caller storage with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] std::expected<nonce_buffer<curve25519xsalsa20poly1305>, errc> seal_into(xsalsa_private_ref key,
                                                                                                                                 public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                                                                 std::span<std::byte const> plaintext,
                                                                                                                                 std::span<std::byte> out,
                                                                                                                                 std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, std::span<std::byte const> plaintext, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in combined format with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal(xsalsa_private_ref key,
                                                 public_key_ref<curve25519xsalsa20poly1305> peer,
                                                 std::span<std::byte const> plaintext,
                                                 nonce_ref<curve25519xsalsa20poly1305> nonce,
                                                 std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
seal_result<curve25519xsalsa20poly1305> seal(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, std::span<std::byte const> plaintext);

/// @brief Encrypt in combined format with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<seal_result<curve25519xsalsa20poly1305>, errc> seal(xsalsa_private_ref key,
                                                                  public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                  std::span<std::byte const> plaintext,
                                                                  std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into guarded storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, std::span<std::byte const> ciphertext, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into guarded storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xsalsa_private_ref key,
                                        public_key_ref<curve25519xsalsa20poly1305> peer,
                                        std::span<std::byte const> ciphertext,
                                        nonce_ref<curve25519xsalsa20poly1305> nonce,
                                        std::nothrow_t tag) noexcept;

/// @brief Open a sealing result using its stored nonce.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param sealed Combined ciphertext and its nonce.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, seal_result<curve25519xsalsa20poly1305> const& sealed);

/// @brief Open a sealing result using its stored nonce (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param sealed Combined ciphertext and its nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, seal_result<curve25519xsalsa20poly1305> const& sealed, std::nothrow_t tag) noexcept;

/// @}

/// @addtogroup potassium_box_xsalsa_combined_precomputed
/// @{

/// @brief Encrypt in combined format into caller storage with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @throws crypto_error If encryption fails.
void seal_into(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in combined format into caller storage with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if encryption fails.
std::expected<void, errc> seal_into(xsalsa_precomputed_ref key,
                                    std::span<std::byte const> plaintext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xsalsa20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into caller storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
void open_into(xsalsa_precomputed_ref key, std::span<std::byte const> ciphertext, std::span<std::byte> out, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into caller storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
std::expected<void, errc> open_into(xsalsa_precomputed_ref key,
                                    std::span<std::byte const> ciphertext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xsalsa20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format into caller storage with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] nonce_buffer<curve25519xsalsa20poly1305> seal_into(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out);

/// @brief Encrypt in combined format into caller storage with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] std::expected<nonce_buffer<curve25519xsalsa20poly1305>, errc> seal_into(xsalsa_precomputed_ref key,
                                                                                                                                 std::span<std::byte const> plaintext,
                                                                                                                                 std::span<std::byte> out,
                                                                                                                                 std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in combined format with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext, nonce_ref<curve25519xsalsa20poly1305> nonce, std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
seal_result<curve25519xsalsa20poly1305> seal(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext);

/// @brief Encrypt in combined format with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<seal_result<curve25519xsalsa20poly1305>, errc> seal(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext, std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into guarded storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xsalsa_precomputed_ref key, std::span<std::byte const> ciphertext, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into guarded storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xsalsa_precomputed_ref key, std::span<std::byte const> ciphertext, nonce_ref<curve25519xsalsa20poly1305> nonce, std::nothrow_t tag) noexcept;

/// @brief Open a sealing result using its stored nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param sealed Combined ciphertext and its nonce.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xsalsa_precomputed_ref key, seal_result<curve25519xsalsa20poly1305> const& sealed);

/// @brief Open a sealing result using its stored nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param sealed Combined ciphertext and its nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xsalsa_precomputed_ref key, seal_result<curve25519xsalsa20poly1305> const& sealed, std::nothrow_t tag) noexcept;

/// @}

/// @addtogroup potassium_box_xchacha_keys
/// @{

/// Borrowed local private key.
using xchacha_private_ref = key_ref<private_key_tag<curve25519xchacha20poly1305>>;
/// Borrowed shared key for a peer.
using xchacha_precomputed_ref = key_ref<precomputed_key_tag<curve25519xchacha20poly1305>>;

/// @brief Derive the shared key into caller-owned storage (reports errors).
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @param[out] out Destination for the confidential shared key.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The output is disjoint from the input keys.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the backend rejects the peer key.
std::expected<void, errc> precompute_into(xchacha_private_ref key,
                                          public_key_ref<curve25519xchacha20poly1305> peer,
                                          key_out<precomputed_key_tag<curve25519xchacha20poly1305>> out,
                                          std::nothrow_t) noexcept;
/// @brief Derive the shared key into caller-owned storage.
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @param[out] out Destination for the confidential shared key.
/// @pre The output is disjoint from the input keys.
/// @throws crypto_error If the backend rejects the peer key.
void precompute_into(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, key_out<precomputed_key_tag<curve25519xchacha20poly1305>> out);

/// @brief Generate a random key pair into caller storage (reports errors).
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Private key bytes. The caller protects and wipes this storage.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @ingroup potassium_box_keypairs
/// @pre The destinations are disjoint.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<curve25519xchacha20poly1305>& pub, std::span<std::byte, 32> secret, std::nothrow_t tag) noexcept;

/// @brief Generate a random key pair into caller storage.
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Private key bytes. The caller protects and wipes this storage.
/// @ingroup potassium_box_keypairs
/// @pre The destinations are disjoint.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<curve25519xchacha20poly1305>& pub, std::span<std::byte, 32> secret);

/// @brief Derive a guarded shared key for repeated communication (reports errors).
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Shared key usable for sealing and opening.
/// The error is @c errc::crypto_failed if the backend rejects the peer key.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secret_key<precomputed_key_tag<curve25519xchacha20poly1305>>, errc> precompute(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, std::nothrow_t tag) noexcept;

/// @brief Derive a guarded shared key for repeated communication.
/// @param key Local private key.
/// @param peer Public key of the peer.
/// @return Shared key usable for sealing and opening.
/// @throws crypto_error If the backend rejects the peer key.
/// @throws std::bad_alloc If allocation fails.
secret_key<precomputed_key_tag<curve25519xchacha20poly1305>> precompute(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer);

/// @}

/// @addtogroup potassium_box_xchacha_combined
/// @{

/// @brief Encrypt in combined format into caller storage with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @throws crypto_error If encryption fails.
void seal_into(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, std::span<std::byte const> plaintext, std::span<std::byte> out, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in combined format into caller storage with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if encryption fails.
std::expected<void, errc> seal_into(xchacha_private_ref key,
                                    public_key_ref<curve25519xchacha20poly1305> peer,
                                    std::span<std::byte const> plaintext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xchacha20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into caller storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
void open_into(xchacha_private_ref key,
               public_key_ref<curve25519xchacha20poly1305> peer,
               std::span<std::byte const> ciphertext,
               std::span<std::byte> out,
               nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into caller storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
std::expected<void, errc> open_into(xchacha_private_ref key,
                                    public_key_ref<curve25519xchacha20poly1305> peer,
                                    std::span<std::byte const> ciphertext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xchacha20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format into caller storage with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] nonce_buffer<curve25519xchacha20poly1305> seal_into(xchacha_private_ref key,
                                                                                                             public_key_ref<curve25519xchacha20poly1305> peer,
                                                                                                             std::span<std::byte const> plaintext,
                                                                                                             std::span<std::byte> out);

/// @brief Encrypt in combined format into caller storage with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] std::expected<nonce_buffer<curve25519xchacha20poly1305>, errc> seal_into(xchacha_private_ref key,
                                                                                                                                  public_key_ref<curve25519xchacha20poly1305> peer,
                                                                                                                                  std::span<std::byte const> plaintext,
                                                                                                                                  std::span<std::byte> out,
                                                                                                                                  std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, std::span<std::byte const> plaintext, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in combined format with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal(xchacha_private_ref key,
                                                 public_key_ref<curve25519xchacha20poly1305> peer,
                                                 std::span<std::byte const> plaintext,
                                                 nonce_ref<curve25519xchacha20poly1305> nonce,
                                                 std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
seal_result<curve25519xchacha20poly1305> seal(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, std::span<std::byte const> plaintext);

/// @brief Encrypt in combined format with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<seal_result<curve25519xchacha20poly1305>, errc> seal(xchacha_private_ref key,
                                                                   public_key_ref<curve25519xchacha20poly1305> peer,
                                                                   std::span<std::byte const> plaintext,
                                                                   std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into guarded storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, std::span<std::byte const> ciphertext, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into guarded storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xchacha_private_ref key,
                                        public_key_ref<curve25519xchacha20poly1305> peer,
                                        std::span<std::byte const> ciphertext,
                                        nonce_ref<curve25519xchacha20poly1305> nonce,
                                        std::nothrow_t tag) noexcept;

/// @brief Open a sealing result using its stored nonce.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param sealed Combined ciphertext and its nonce.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, seal_result<curve25519xchacha20poly1305> const& sealed);

/// @brief Open a sealing result using its stored nonce (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param sealed Combined ciphertext and its nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, seal_result<curve25519xchacha20poly1305> const& sealed, std::nothrow_t tag) noexcept;

/// @}

/// @addtogroup potassium_box_xchacha_combined_precomputed
/// @{

/// @brief Encrypt in combined format into caller storage with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @throws crypto_error If encryption fails.
void seal_into(xchacha_precomputed_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in combined format into caller storage with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if encryption fails.
std::expected<void, errc> seal_into(xchacha_precomputed_ref key,
                                    std::span<std::byte const> plaintext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xchacha20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into caller storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
void open_into(xchacha_precomputed_ref key, std::span<std::byte const> ciphertext, std::span<std::byte> out, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into caller storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
std::expected<void, errc> open_into(xchacha_precomputed_ref key,
                                    std::span<std::byte const> ciphertext,
                                    std::span<std::byte> out,
                                    nonce_ref<curve25519xchacha20poly1305> nonce,
                                    std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format into caller storage with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] nonce_buffer<curve25519xchacha20poly1305> seal_into(xchacha_precomputed_ref key,
                                                                                                             std::span<std::byte const> plaintext,
                                                                                                             std::span<std::byte> out);

/// @brief Encrypt in combined format into caller storage with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] std::expected<nonce_buffer<curve25519xchacha20poly1305>, errc> seal_into(xchacha_precomputed_ref key,
                                                                                                                                  std::span<std::byte const> plaintext,
                                                                                                                                  std::span<std::byte> out,
                                                                                                                                  std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal(xchacha_precomputed_ref key, std::span<std::byte const> plaintext, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in combined format with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return The authentication tag followed by encrypted message bytes.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal(xchacha_precomputed_ref key, std::span<std::byte const> plaintext, nonce_ref<curve25519xchacha20poly1305> nonce, std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
seal_result<curve25519xchacha20poly1305> seal(xchacha_precomputed_ref key, std::span<std::byte const> plaintext);
/// @brief Encrypt in combined format with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<seal_result<curve25519xchacha20poly1305>, errc> seal(xchacha_precomputed_ref key, std::span<std::byte const> plaintext, std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into guarded storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xchacha_precomputed_ref key, std::span<std::byte const> ciphertext, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt combined ciphertext into guarded storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xchacha_precomputed_ref key, std::span<std::byte const> ciphertext, nonce_ref<curve25519xchacha20poly1305> nonce, std::nothrow_t tag) noexcept;

/// @brief Open a sealing result using its stored nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param sealed Combined ciphertext and its nonce.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xchacha_precomputed_ref key, seal_result<curve25519xchacha20poly1305> const& sealed);

/// @brief Open a sealing result using its stored nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param sealed Combined ciphertext and its nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xchacha_precomputed_ref key, seal_result<curve25519xchacha20poly1305> const& sealed, std::nothrow_t tag) noexcept;

/// @}

}  // namespace potassium::box

export namespace potassium
{
/// Select the native Box generator for algorithms with a keypair backend.
/// @ingroup potassium_box_keypairs
template <class A>
    requires requires(public_key<A>& pub, std::span<std::byte, algorithm_traits<A>::secret_key_size> secret) { box::generate_keypair_into(pub, secret); }
struct key_traits<box::keypair<A>>
{
    /// Writes a matching public key and private key directly into their destinations.
    struct generator
    {
        /// Generate a key pair using the backend for A.
        void operator()(public_key<A>& pub, std::span<std::byte, algorithm_traits<A>::secret_key_size> secret) const { box::generate_keypair_into(pub, secret); }
    };
};
}  // namespace potassium

export namespace potassium::box
{
/// @addtogroup potassium_box_keypairs
/// @{

/// @brief Generate a random key pair into caller storage (reports errors).
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Destination for the private key.
/// @tparam A Box algorithm.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The destinations are disjoint.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if key generation fails.
template <class A>
std::expected<void, errc> generate_keypair_into(public_key<A>& pub, std::type_identity_t<key_out<private_key_tag<A>>> secret, std::nothrow_t) noexcept
{
    return generate_keypair_into(pub, secret.bytes(), std::nothrow);
}

/// @brief Generate a random key pair into caller storage.
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Destination for the private key.
/// @tparam A Box algorithm.
/// @pre The destinations are disjoint.
/// @throws crypto_error If key generation fails.
template <class A>
void generate_keypair_into(public_key<A>& pub, std::type_identity_t<key_out<private_key_tag<A>>> secret)
{
    auto result = generate_keypair_into(pub, secret, std::nothrow);
    if (!result) throw_error(result.error());
}

/// @brief Generate a random owning key pair (reports errors).
/// @tparam A Box algorithm, defaulting to @c box_default.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Move-only key pair with a guarded private key.
/// The error is @c errc::crypto_failed if key generation fails.
/// Allocation failures report @c errc::allocation_failed.
template <class A = box_default>
std::expected<keypair<A>, errc> generate_keypair(std::nothrow_t tag) noexcept
try
{
    keypair<A> pair{for_overwrite};
    auto status = generate_keypair_into(pair.public_key, pair.secret_key.writable_bytes(), std::nothrow);
    if (!status) return std::unexpected(status.error());
    return pair;
}
catch (std::bad_alloc const&)
{
    return std::unexpected(errc::allocation_failed);
}

/// @brief Generate a random owning key pair.
/// @tparam A Box algorithm, defaulting to @c box_default.
/// @return Move-only key pair with a guarded private key.
/// @throws crypto_error If key generation fails.
/// @throws std::bad_alloc If allocation fails.
template <class A = box_default>
keypair<A> generate_keypair()
{
    auto result = generate_keypair<A>(std::nothrow);
    if (!result) throw_error(result.error());
    return std::move(*result);
}

/// @}

}  // namespace potassium::box

export namespace potassium::box
{
/// @addtogroup potassium_box_keypairs
/// @{

/// @brief Derive a matching key pair from a confidential seed into caller storage.
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Destination for the private key.
/// @param seed Confidential seed for deterministic generation.
/// @pre The destinations are disjoint from each other and from the seed.
/// @post On cryptographic failure, the private-key destination is wiped.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<curve25519xsalsa20poly1305>& pub, key_out<private_key_tag<curve25519xsalsa20poly1305>> secret, key_ref<seed_tag<curve25519xsalsa20poly1305>> seed);

/// @brief Derive a matching key pair from a confidential seed into caller storage (reports errors).
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Destination for the private key.
/// @param seed Confidential seed for deterministic generation.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The destinations are disjoint from each other and from the seed.
/// @post On cryptographic failure, the private-key destination is wiped.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<curve25519xsalsa20poly1305>& pub,
                                                key_out<private_key_tag<curve25519xsalsa20poly1305>> secret,
                                                key_ref<seed_tag<curve25519xsalsa20poly1305>> seed,
                                                std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_xsalsa_anonymous
/// @{

/// @brief Seal an anonymous message.
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @return Anonymous sealed box containing the ephemeral public key, tag, and encrypted message.
/// @throws crypto_error If the recipient public key is rejected.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal_anonymous(public_key_ref<curve25519xsalsa20poly1305> recipient, std::span<std::byte const> plaintext);

/// @brief Seal an anonymous message (reports errors).
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @return Anonymous sealed box containing the ephemeral public key, tag, and encrypted message.
/// The error is @c errc::crypto_failed if the recipient public key is rejected.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal_anonymous(public_key_ref<curve25519xsalsa20poly1305> recipient, std::span<std::byte const> plaintext, std::nothrow_t) noexcept;

/// @brief Seal an anonymous message into caller storage.
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the ephemeral public key, tag, and encrypted message.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @pre Output is disjoint from all inputs and holds plaintext length plus @c sealed_overhead bytes.
/// @throws crypto_error If the recipient public key is rejected.
void seal_anonymous_into(public_key_ref<curve25519xsalsa20poly1305> recipient, std::span<std::byte const> plaintext, std::span<std::byte> out);

/// @brief Seal an anonymous message into caller storage (reports errors).
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the ephemeral public key, tag, and encrypted message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @pre Output is disjoint from all inputs and holds plaintext length plus @c sealed_overhead bytes.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the recipient public key is rejected.
std::expected<void, errc> seal_anonymous_into(public_key_ref<curve25519xsalsa20poly1305> recipient, std::span<std::byte const> plaintext, std::span<std::byte> out, std::nothrow_t) noexcept;

/// @brief Open an anonymous sealed box into guarded storage.
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @pre The recipient public and private keys belong to the same pair.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the sealed box has an invalid length or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_anonymous(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> recipient, std::span<std::byte const> ciphertext);

/// @brief Open an anonymous sealed box into guarded storage (reports errors).
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The recipient public and private keys belong to the same pair.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the sealed box has an invalid length or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_anonymous(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> recipient, std::span<std::byte const> ciphertext, std::nothrow_t) noexcept;

/// @brief Open an anonymous sealed box into caller storage.
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @pre The recipient public and private keys belong to the same pair.
/// @pre Output is disjoint from all inputs.
/// @pre For a sealed box of valid length, output holds ciphertext length minus @c sealed_overhead bytes.
/// @throws crypto_error If the sealed box has an invalid length or fails authentication.
void open_anonymous_into(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> recipient, std::span<std::byte const> ciphertext, std::span<std::byte> out);

/// @brief Open an anonymous sealed box into caller storage (reports errors).
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The recipient public and private keys belong to the same pair.
/// @pre Output is disjoint from all inputs.
/// @pre For a sealed box of valid length, output holds ciphertext length minus @c sealed_overhead bytes.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the sealed box has an invalid length or fails authentication.
std::expected<void, errc> open_anonymous_into(xsalsa_private_ref key,
                                              public_key_ref<curve25519xsalsa20poly1305> recipient,
                                              std::span<std::byte const> ciphertext,
                                              std::span<std::byte> out,
                                              std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_xsalsa_detached
/// @{

/// @brief Encrypt in detached format into caller storage with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] mac_buffer<curve25519xsalsa20poly1305> seal_detached_into(xsalsa_private_ref key,
                                                                                                                 public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                                                 std::span<std::byte const> plaintext,
                                                                                                                 std::span<std::byte> out,
                                                                                                                 nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in detached format into caller storage with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] std::expected<mac_buffer<curve25519xsalsa20poly1305>, errc> seal_detached_into(xsalsa_private_ref key,
                                                                                                                                      public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                                                                      std::span<std::byte const> plaintext,
                                                                                                                                      std::span<std::byte> out,
                                                                                                                                      nonce_ref<curve25519xsalsa20poly1305> nonce,
                                                                                                                                      std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] detached_mac_nonce<curve25519xsalsa20poly1305> seal_detached_into(xsalsa_private_ref key,
                                                                                                                                   public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                                                                   std::span<std::byte const> plaintext,
                                                                                                                                   std::span<std::byte> out);

/// @brief Encrypt in detached format into caller storage with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] std::expected<detached_mac_nonce<curve25519xsalsa20poly1305>, errc> seal_detached_into(xsalsa_private_ref key,
                                                                                                                                                        public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                                                                                        std::span<std::byte const> plaintext,
                                                                                                                                                        std::span<std::byte> out,
                                                                                                                                                        std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_ciphertext<curve25519xsalsa20poly1305> seal_detached(xsalsa_private_ref key,
                                                              public_key_ref<curve25519xsalsa20poly1305> peer,
                                                              std::span<std::byte const> plaintext,
                                                              nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in detached format with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_ciphertext<curve25519xsalsa20poly1305>, errc> seal_detached(xsalsa_private_ref key,
                                                                                   public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                   std::span<std::byte const> plaintext,
                                                                                   nonce_ref<curve25519xsalsa20poly1305> nonce,
                                                                                   std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_seal_result<curve25519xsalsa20poly1305> seal_detached(xsalsa_private_ref key, public_key_ref<curve25519xsalsa20poly1305> peer, std::span<std::byte const> plaintext);

/// @brief Encrypt in detached format with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_seal_result<curve25519xsalsa20poly1305>, errc> seal_detached(xsalsa_private_ref key,
                                                                                    public_key_ref<curve25519xsalsa20poly1305> peer,
                                                                                    std::span<std::byte const> plaintext,
                                                                                    std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into guarded storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_detached(xsalsa_private_ref key,
                            public_key_ref<curve25519xsalsa20poly1305> peer,
                            std::span<std::byte const> ciphertext,
                            mac_buffer<curve25519xsalsa20poly1305> const& mac,
                            nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into guarded storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_detached(xsalsa_private_ref key,
                                                 public_key_ref<curve25519xsalsa20poly1305> peer,
                                                 std::span<std::byte const> ciphertext,
                                                 mac_buffer<curve25519xsalsa20poly1305> const& mac,
                                                 nonce_ref<curve25519xsalsa20poly1305> nonce,
                                                 std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into caller storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
void open_detached_into(xsalsa_private_ref key,
                        public_key_ref<curve25519xsalsa20poly1305> peer,
                        std::span<std::byte const> ciphertext,
                        mac_buffer<curve25519xsalsa20poly1305> const& mac,
                        std::span<std::byte> out,
                        nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into caller storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
std::expected<void, errc> open_detached_into(xsalsa_private_ref key,
                                             public_key_ref<curve25519xsalsa20poly1305> peer,
                                             std::span<std::byte const> ciphertext,
                                             mac_buffer<curve25519xsalsa20poly1305> const& mac,
                                             std::span<std::byte> out,
                                             nonce_ref<curve25519xsalsa20poly1305> nonce,
                                             std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_xsalsa_detached_precomputed
/// @{

/// @brief Encrypt in detached format into caller storage with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] mac_buffer<curve25519xsalsa20poly1305> seal_detached_into(xsalsa_precomputed_ref key,
                                                                                                                 std::span<std::byte const> plaintext,
                                                                                                                 std::span<std::byte> out,
                                                                                                                 nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in detached format into caller storage with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] std::expected<mac_buffer<curve25519xsalsa20poly1305>, errc> seal_detached_into(xsalsa_precomputed_ref key,
                                                                                                                                      std::span<std::byte const> plaintext,
                                                                                                                                      std::span<std::byte> out,
                                                                                                                                      nonce_ref<curve25519xsalsa20poly1305> nonce,
                                                                                                                                      std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] detached_mac_nonce<curve25519xsalsa20poly1305> seal_detached_into(xsalsa_precomputed_ref key,
                                                                                                                                   std::span<std::byte const> plaintext,
                                                                                                                                   std::span<std::byte> out);

/// @brief Encrypt in detached format into caller storage with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] std::expected<detached_mac_nonce<curve25519xsalsa20poly1305>, errc> seal_detached_into(xsalsa_precomputed_ref key,
                                                                                                                                                        std::span<std::byte const> plaintext,
                                                                                                                                                        std::span<std::byte> out,
                                                                                                                                                        std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_ciphertext<curve25519xsalsa20poly1305> seal_detached(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Encrypt in detached format with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_ciphertext<curve25519xsalsa20poly1305>, errc> seal_detached(xsalsa_precomputed_ref key,
                                                                                   std::span<std::byte const> plaintext,
                                                                                   nonce_ref<curve25519xsalsa20poly1305> nonce,
                                                                                   std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_seal_result<curve25519xsalsa20poly1305> seal_detached(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext);

/// @brief Encrypt in detached format with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xsalsa20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_seal_result<curve25519xsalsa20poly1305>, errc> seal_detached(xsalsa_precomputed_ref key, std::span<std::byte const> plaintext, std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into guarded storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_detached(xsalsa_precomputed_ref key, std::span<std::byte const> ciphertext, mac_buffer<curve25519xsalsa20poly1305> const& mac, nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into guarded storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_detached(xsalsa_precomputed_ref key,
                                                 std::span<std::byte const> ciphertext,
                                                 mac_buffer<curve25519xsalsa20poly1305> const& mac,
                                                 nonce_ref<curve25519xsalsa20poly1305> nonce,
                                                 std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into caller storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
void open_detached_into(xsalsa_precomputed_ref key,
                        std::span<std::byte const> ciphertext,
                        mac_buffer<curve25519xsalsa20poly1305> const& mac,
                        std::span<std::byte> out,
                        nonce_ref<curve25519xsalsa20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into caller storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
std::expected<void, errc> open_detached_into(xsalsa_precomputed_ref key,
                                             std::span<std::byte const> ciphertext,
                                             mac_buffer<curve25519xsalsa20poly1305> const& mac,
                                             std::span<std::byte> out,
                                             nonce_ref<curve25519xsalsa20poly1305> nonce,
                                             std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_keypairs
/// @{

/// @brief Derive a matching key pair from a confidential seed into caller storage.
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Destination for the private key.
/// @param seed Confidential seed for deterministic generation.
/// @pre The destinations are disjoint from each other and from the seed.
/// @post On cryptographic failure, the private-key destination is wiped.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<curve25519xchacha20poly1305>& pub, key_out<private_key_tag<curve25519xchacha20poly1305>> secret, key_ref<seed_tag<curve25519xchacha20poly1305>> seed);

/// @brief Derive a matching key pair from a confidential seed into caller storage (reports errors).
/// @param[out] pub Public key to distribute to peers.
/// @param[out] secret Destination for the private key.
/// @param seed Confidential seed for deterministic generation.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The destinations are disjoint from each other and from the seed.
/// @post On cryptographic failure, the private-key destination is wiped.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<curve25519xchacha20poly1305>& pub,
                                                key_out<private_key_tag<curve25519xchacha20poly1305>> secret,
                                                key_ref<seed_tag<curve25519xchacha20poly1305>> seed,
                                                std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_xchacha_anonymous
/// @{

/// @brief Seal an anonymous message.
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @return Anonymous sealed box containing the ephemeral public key, tag, and encrypted message.
/// @throws crypto_error If the recipient public key is rejected.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal_anonymous(public_key_ref<curve25519xchacha20poly1305> recipient, std::span<std::byte const> plaintext);

/// @brief Seal an anonymous message (reports errors).
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @return Anonymous sealed box containing the ephemeral public key, tag, and encrypted message.
/// The error is @c errc::crypto_failed if the recipient public key is rejected.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal_anonymous(public_key_ref<curve25519xchacha20poly1305> recipient, std::span<std::byte const> plaintext, std::nothrow_t) noexcept;

/// @brief Seal an anonymous message into caller storage.
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the ephemeral public key, tag, and encrypted message.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @pre Output is disjoint from all inputs and holds plaintext length plus @c sealed_overhead bytes.
/// @throws crypto_error If the recipient public key is rejected.
void seal_anonymous_into(public_key_ref<curve25519xchacha20poly1305> recipient, std::span<std::byte const> plaintext, std::span<std::byte> out);

/// @brief Seal an anonymous message into caller storage (reports errors).
/// @param recipient Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the ephemeral public key, tag, and encrypted message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Plaintext length plus @c sealed_overhead fits in @c std::size_t.
/// @pre Output is disjoint from all inputs and holds plaintext length plus @c sealed_overhead bytes.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the recipient public key is rejected.
std::expected<void, errc> seal_anonymous_into(public_key_ref<curve25519xchacha20poly1305> recipient, std::span<std::byte const> plaintext, std::span<std::byte> out, std::nothrow_t) noexcept;

/// @brief Open an anonymous sealed box into guarded storage.
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @pre The recipient public and private keys belong to the same pair.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the sealed box has an invalid length or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_anonymous(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> recipient, std::span<std::byte const> ciphertext);

/// @brief Open an anonymous sealed box into guarded storage (reports errors).
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The recipient public and private keys belong to the same pair.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the sealed box has an invalid length or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_anonymous(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> recipient, std::span<std::byte const> ciphertext, std::nothrow_t) noexcept;

/// @brief Open an anonymous sealed box into caller storage.
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @pre The recipient public and private keys belong to the same pair.
/// @pre Output is disjoint from all inputs.
/// @pre For a sealed box of valid length, output holds ciphertext length minus @c sealed_overhead bytes.
/// @throws crypto_error If the sealed box has an invalid length or fails authentication.
void open_anonymous_into(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> recipient, std::span<std::byte const> ciphertext, std::span<std::byte> out);

/// @brief Open an anonymous sealed box into caller storage (reports errors).
/// @param key Recipient's private key.
/// @param recipient Recipient's public key.
/// @param ciphertext Ephemeral public key, tag, and encrypted message from anonymous sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @note Pass @c std::nothrow as the final argument.
/// @pre The recipient public and private keys belong to the same pair.
/// @pre Output is disjoint from all inputs.
/// @pre For a sealed box of valid length, output holds ciphertext length minus @c sealed_overhead bytes.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the sealed box has an invalid length or fails authentication.
std::expected<void, errc> open_anonymous_into(xchacha_private_ref key,
                                              public_key_ref<curve25519xchacha20poly1305> recipient,
                                              std::span<std::byte const> ciphertext,
                                              std::span<std::byte> out,
                                              std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_xchacha_detached
/// @{

/// @brief Encrypt in detached format into caller storage with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] mac_buffer<curve25519xchacha20poly1305> seal_detached_into(xchacha_private_ref key,
                                                                                                                  public_key_ref<curve25519xchacha20poly1305> peer,
                                                                                                                  std::span<std::byte const> plaintext,
                                                                                                                  std::span<std::byte> out,
                                                                                                                  nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in detached format into caller storage with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] std::expected<mac_buffer<curve25519xchacha20poly1305>, errc> seal_detached_into(xchacha_private_ref key,
                                                                                                                                       public_key_ref<curve25519xchacha20poly1305> peer,
                                                                                                                                       std::span<std::byte const> plaintext,
                                                                                                                                       std::span<std::byte> out,
                                                                                                                                       nonce_ref<curve25519xchacha20poly1305> nonce,
                                                                                                                                       std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] detached_mac_nonce<curve25519xchacha20poly1305> seal_detached_into(xchacha_private_ref key,
                                                                                                                                    public_key_ref<curve25519xchacha20poly1305> peer,
                                                                                                                                    std::span<std::byte const> plaintext,
                                                                                                                                    std::span<std::byte> out);

/// @brief Encrypt in detached format into caller storage with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] std::expected<detached_mac_nonce<curve25519xchacha20poly1305>, errc>
seal_detached_into(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, std::span<std::byte const> plaintext, std::span<std::byte> out, std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with an explicit nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_ciphertext<curve25519xchacha20poly1305> seal_detached(xchacha_private_ref key,
                                                               public_key_ref<curve25519xchacha20poly1305> peer,
                                                               std::span<std::byte const> plaintext,
                                                               nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in detached format with an explicit nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_ciphertext<curve25519xchacha20poly1305>, errc> seal_detached(xchacha_private_ref key,
                                                                                    public_key_ref<curve25519xchacha20poly1305> peer,
                                                                                    std::span<std::byte const> plaintext,
                                                                                    nonce_ref<curve25519xchacha20poly1305> nonce,
                                                                                    std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with a generated nonce.
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_seal_result<curve25519xchacha20poly1305> seal_detached(xchacha_private_ref key, public_key_ref<curve25519xchacha20poly1305> peer, std::span<std::byte const> plaintext);

/// @brief Encrypt in detached format with a generated nonce (reports errors).
/// @param key Local private key.
/// @param peer Recipient's public key.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_seal_result<curve25519xchacha20poly1305>, errc> seal_detached(xchacha_private_ref key,
                                                                                     public_key_ref<curve25519xchacha20poly1305> peer,
                                                                                     std::span<std::byte const> plaintext,
                                                                                     std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into guarded storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_detached(xchacha_private_ref key,
                            public_key_ref<curve25519xchacha20poly1305> peer,
                            std::span<std::byte const> ciphertext,
                            mac_buffer<curve25519xchacha20poly1305> const& mac,
                            nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into guarded storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_detached(xchacha_private_ref key,
                                                 public_key_ref<curve25519xchacha20poly1305> peer,
                                                 std::span<std::byte const> ciphertext,
                                                 mac_buffer<curve25519xchacha20poly1305> const& mac,
                                                 nonce_ref<curve25519xchacha20poly1305> nonce,
                                                 std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into caller storage.
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
void open_detached_into(xchacha_private_ref key,
                        public_key_ref<curve25519xchacha20poly1305> peer,
                        std::span<std::byte const> ciphertext,
                        mac_buffer<curve25519xchacha20poly1305> const& mac,
                        std::span<std::byte> out,
                        nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into caller storage (reports errors).
/// @param key Local private key.
/// @param peer Sender's public key.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
std::expected<void, errc> open_detached_into(xchacha_private_ref key,
                                             public_key_ref<curve25519xchacha20poly1305> peer,
                                             std::span<std::byte const> ciphertext,
                                             mac_buffer<curve25519xchacha20poly1305> const& mac,
                                             std::span<std::byte> out,
                                             nonce_ref<curve25519xchacha20poly1305> nonce,
                                             std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_xchacha_detached_precomputed
/// @{

/// @brief Encrypt in detached format into caller storage with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] mac_buffer<curve25519xchacha20poly1305> seal_detached_into(xchacha_precomputed_ref key,
                                                                                                                  std::span<std::byte const> plaintext,
                                                                                                                  std::span<std::byte> out,
                                                                                                                  nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in detached format into caller storage with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] std::expected<mac_buffer<curve25519xchacha20poly1305>, errc> seal_detached_into(xchacha_precomputed_ref key,
                                                                                                                                       std::span<std::byte const> plaintext,
                                                                                                                                       std::span<std::byte> out,
                                                                                                                                       nonce_ref<curve25519xchacha20poly1305> nonce,
                                                                                                                                       std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] detached_mac_nonce<curve25519xchacha20poly1305> seal_detached_into(xchacha_precomputed_ref key,
                                                                                                                                    std::span<std::byte const> plaintext,
                                                                                                                                    std::span<std::byte> out);

/// @brief Encrypt in detached format into caller storage with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] std::expected<detached_mac_nonce<curve25519xchacha20poly1305>, errc> seal_detached_into(xchacha_precomputed_ref key,
                                                                                                                                                         std::span<std::byte const> plaintext,
                                                                                                                                                         std::span<std::byte> out,
                                                                                                                                                         std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with an explicit nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_ciphertext<curve25519xchacha20poly1305> seal_detached(xchacha_precomputed_ref key, std::span<std::byte const> plaintext, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Encrypt in detached format with an explicit nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @pre The nonce is unique across both directions of communication with this pairwise key.
/// @return Ciphertext and separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_ciphertext<curve25519xchacha20poly1305>, errc> seal_detached(xchacha_precomputed_ref key,
                                                                                    std::span<std::byte const> plaintext,
                                                                                    nonce_ref<curve25519xchacha20poly1305> nonce,
                                                                                    std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with a generated nonce.
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_seal_result<curve25519xchacha20poly1305> seal_detached(xchacha_precomputed_ref key, std::span<std::byte const> plaintext);

/// @brief Encrypt in detached format with a generated nonce (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<curve25519xchacha20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_seal_result<curve25519xchacha20poly1305>, errc> seal_detached(xchacha_precomputed_ref key, std::span<std::byte const> plaintext, std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into guarded storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_detached(xchacha_precomputed_ref key, std::span<std::byte const> ciphertext, mac_buffer<curve25519xchacha20poly1305> const& mac, nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into guarded storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_detached(xchacha_precomputed_ref key,
                                                 std::span<std::byte const> ciphertext,
                                                 mac_buffer<curve25519xchacha20poly1305> const& mac,
                                                 nonce_ref<curve25519xchacha20poly1305> nonce,
                                                 std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into caller storage.
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
void open_detached_into(xchacha_precomputed_ref key,
                        std::span<std::byte const> ciphertext,
                        mac_buffer<curve25519xchacha20poly1305> const& mac,
                        std::span<std::byte> out,
                        nonce_ref<curve25519xchacha20poly1305> nonce);

/// @brief Authenticate and decrypt detached ciphertext into caller storage (reports errors).
/// @param key Shared key derived by @c precompute for this peer.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
std::expected<void, errc> open_detached_into(xchacha_precomputed_ref key,
                                             std::span<std::byte const> ciphertext,
                                             mac_buffer<curve25519xchacha20poly1305> const& mac,
                                             std::span<std::byte> out,
                                             nonce_ref<curve25519xchacha20poly1305> nonce,
                                             std::nothrow_t) noexcept;

/// @}

/// @addtogroup potassium_box_keypairs
/// @{

/// @brief Derive an owning key pair from a confidential seed (reports errors).
/// @tparam A Box algorithm, defaulting to @c box_default.
/// @param seed Confidential seed for deterministic generation.
/// @note Pass @c std::nothrow as the final argument.
/// @return Move-only key pair with a guarded private key.
/// The error is @c errc::crypto_failed if key generation fails.
/// Allocation failures report @c errc::allocation_failed.
template <class A = box_default>
std::expected<keypair<A>, errc> generate_keypair(key_ref<seed_tag<A>> seed, std::nothrow_t) noexcept
try
{
    keypair<A> pair{for_overwrite};
    auto status = generate_keypair_into(pair.public_key, pair.secret_key, seed, std::nothrow);
    if (!status) return std::unexpected(status.error());
    return pair;
}
catch (std::bad_alloc const&)
{
    return std::unexpected(errc::allocation_failed);
}

/// @brief Derive an owning key pair from a confidential seed.
/// @tparam A Box algorithm, defaulting to @c box_default.
/// @param seed Confidential seed for deterministic generation.
/// @return Move-only key pair with a guarded private key.
/// @throws crypto_error If key generation fails.
/// @throws std::bad_alloc If allocation fails.
template <class A = box_default>
keypair<A> generate_keypair(key_ref<seed_tag<A>> seed)
{
    auto result = generate_keypair(seed, std::nothrow);
    if (!result) throw_error(result.error());
    return std::move(*result);
}

/// @}

}  // namespace potassium::box

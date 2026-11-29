// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>

/// @brief Symmetric authenticated encryption with explicit or generated nonces.
/// Browse the @ref potassium_secretbox "SecretBox topics" by operation and algorithm.
/// @see @ref potassium_secretbox
export module potassium.secretbox;

export import potassium.core;
import std;

/// @defgroup potassium_secretbox SecretBox
/// @brief Import @c potassium.secretbox to encrypt and authenticate independent messages with a secret key shared by sender and recipient.
///
/// Keep the nonce alongside the ciphertext.
/// Use the generated nonce or supply a nonce that has never been used for encryption with the same key.
///
/// Use the combined format to put the authentication tag and ciphertext in a single buffer.
/// Use the detached format when the protocol keeps the authentication tag separate.
///
/// Pass @c std::nothrow as the final argument to receive a @c std::expected result.
/// Overloads without this argument throw on failure.

/// @defgroup potassium_secretbox_xsalsa XSalsa20-Poly1305
/// @ingroup potassium_secretbox
/// @brief This is the default SecretBox algorithm.

/// @defgroup potassium_secretbox_xsalsa_combined Combined messages
/// @ingroup potassium_secretbox_xsalsa
/// @brief The 16-byte authentication tag precedes the encrypted message.
/// Use @c seal_into or @c open_into to supply the output buffer.

/// @defgroup potassium_secretbox_xsalsa_detached Detached messages
/// @ingroup potassium_secretbox_xsalsa
/// @brief Ciphertext is the same length as the plaintext.
/// Keep its separate message authentication code (MAC) and nonce to open it.

/// @defgroup potassium_secretbox_xchacha XChaCha20-Poly1305
/// @ingroup potassium_secretbox
/// @brief This variant uses the SecretBox wire format.

/// @defgroup potassium_secretbox_xchacha_combined Combined messages
/// @ingroup potassium_secretbox_xchacha
/// @brief The 16-byte authentication tag precedes the encrypted message.
/// Use @c seal_into or @c open_into to supply the output buffer.

/// @defgroup potassium_secretbox_xchacha_detached Detached messages
/// @ingroup potassium_secretbox_xchacha
/// @brief Ciphertext is the same length as the plaintext.
/// Keep its separate message authentication code (MAC) and nonce to open it.

/// @brief Symmetric authenticated encryption.
/// Browse the @ref potassium_secretbox "SecretBox topics" by operation and algorithm.
/// @see @ref potassium_secretbox
export namespace potassium::secretbox
{

/// @struct potassium::secretbox::xsalsa20poly1305
/// @brief XSalsa20-Poly1305 SecretBox algorithm tag.
/// @ingroup potassium_secretbox_xsalsa
struct xsalsa20poly1305;

/// @struct potassium::secretbox::xchacha20poly1305
/// @brief XChaCha20-Poly1305 SecretBox algorithm tag.
/// @ingroup potassium_secretbox_xchacha
struct xchacha20poly1305;

/// Algorithm selected by default for SecretBox.
/// @ingroup potassium_secretbox
using secretbox_default = xsalsa20poly1305;

/// Result of sealing with a generated nonce.
/// @tparam A SecretBox algorithm used to seal the message.
/// @ingroup potassium_secretbox
template <class A>
struct seal_result
{
    /// Authentication tag followed by encrypted message bytes.
    std::vector<std::byte> ciphertext;
    /// Nonce required to authenticate and decrypt the ciphertext.
    nonce_buffer<A> nonce;
};
}  // namespace potassium::secretbox

export namespace potassium
{
/// Byte dimensions and message limit for XSalsa20-Poly1305.
/// @ingroup potassium_secretbox_xsalsa
template <>
struct algorithm_traits<secretbox::xsalsa20poly1305>
{
    /// Secret key length in bytes.
    static constexpr std::size_t key_size = crypto_secretbox_KEYBYTES;
    /// Nonce length in bytes.
    static constexpr std::size_t nonce_size = crypto_secretbox_NONCEBYTES;
    /// Authentication tag length in bytes.
    static constexpr std::size_t mac_size = crypto_secretbox_MACBYTES;
    /// Maximum plaintext length accepted by seal, in bytes.
    static constexpr std::size_t messagebytes_max = crypto_secretbox_MESSAGEBYTES_MAX;
};

/// Confidential key traits for XSalsa20-Poly1305 SecretBox.
/// @ingroup potassium_secretbox_xsalsa
template <>
struct key_traits<secretbox::xsalsa20poly1305>
{
    /// Default generator for this key purpose.
    using generator = random_key_generator;

    /// Secret key length in bytes.
    static constexpr std::size_t size = algorithm_traits<secretbox::xsalsa20poly1305>::key_size;
};

/// Byte dimensions and message limit for XChaCha20-Poly1305.
/// @ingroup potassium_secretbox_xchacha
template <>
struct algorithm_traits<secretbox::xchacha20poly1305>
{
    /// Secret key length in bytes.
    static constexpr std::size_t key_size = crypto_secretbox_xchacha20poly1305_KEYBYTES;
    /// Nonce length in bytes.
    static constexpr std::size_t nonce_size = crypto_secretbox_xchacha20poly1305_NONCEBYTES;
    /// Authentication tag length in bytes.
    static constexpr std::size_t mac_size = crypto_secretbox_xchacha20poly1305_MACBYTES;
    /// Maximum plaintext length accepted by seal, in bytes.
    static constexpr std::size_t messagebytes_max = crypto_secretbox_xchacha20poly1305_MESSAGEBYTES_MAX;
};

/// Confidential key traits for XChaCha20-Poly1305 SecretBox.
/// @ingroup potassium_secretbox_xchacha
template <>
struct key_traits<secretbox::xchacha20poly1305>
{
    /// Default generator for this key purpose.
    using generator = random_key_generator;

    /// Secret key length in bytes.
    static constexpr std::size_t size = algorithm_traits<secretbox::xchacha20poly1305>::key_size;
};
}  // namespace potassium

export namespace potassium::secretbox
{
/// Borrowed key for XChaCha20-Poly1305.
/// @ingroup potassium_secretbox_xchacha
using xchacha_key_ref = key_ref<xchacha20poly1305>;
/// Borrowed nonce for XChaCha20-Poly1305.
/// @ingroup potassium_secretbox_xchacha
using xchacha_nonce_ref = nonce_ref<xchacha20poly1305>;
/// Owning nonce for XChaCha20-Poly1305.
/// @ingroup potassium_secretbox_xchacha
using xchacha_nonce_buffer = nonce_buffer<xchacha20poly1305>;
/// Combined ciphertext and generated nonce for XChaCha20-Poly1305.
/// @ingroup potassium_secretbox_xchacha
using xchacha_seal_result = seal_result<xchacha20poly1305>;

/// @addtogroup potassium_secretbox_xchacha_combined
/// @{

/// @brief Encrypt in combined format into caller storage with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @throws crypto_error If encryption fails.
void seal_into(xchacha_key_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out, xchacha_nonce_ref nonce);

/// @brief Encrypt in combined format into caller storage with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if encryption fails.
std::expected<void, errc> seal_into(xchacha_key_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out, xchacha_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into caller storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
void open_into(xchacha_key_ref key, std::span<std::byte const> ciphertext, std::span<std::byte> out, xchacha_nonce_ref nonce);

/// @brief Authenticate and decrypt combined ciphertext into caller storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
std::expected<void, errc> open_into(xchacha_key_ref key, std::span<std::byte const> ciphertext, std::span<std::byte> out, xchacha_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format into caller storage with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] xchacha_nonce_buffer seal_into(xchacha_key_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out);

/// @brief Encrypt in combined format into caller storage with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] std::expected<xchacha_nonce_buffer, errc> seal_into(xchacha_key_ref key,
                                                                                                             std::span<std::byte const> plaintext,
                                                                                                             std::span<std::byte> out,
                                                                                                             std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return The authentication tag followed by encrypted message bytes.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal(xchacha_key_ref key, std::span<std::byte const> plaintext, xchacha_nonce_ref nonce);

/// @brief Encrypt in combined format with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return The authentication tag followed by encrypted message bytes.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal(xchacha_key_ref key, std::span<std::byte const> plaintext, xchacha_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
xchacha_seal_result seal(xchacha_key_ref key, std::span<std::byte const> plaintext);

/// @brief Encrypt in combined format with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<xchacha_seal_result, errc> seal(xchacha_key_ref key, std::span<std::byte const> plaintext, std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into guarded storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xchacha_key_ref key, std::span<std::byte const> ciphertext, xchacha_nonce_ref nonce);

/// @brief Authenticate and decrypt combined ciphertext into guarded storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xchacha_key_ref key, std::span<std::byte const> ciphertext, xchacha_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Open a sealing result using its stored nonce.
/// @param key Secret key used to seal the message.
/// @param sealed Combined ciphertext and its nonce.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xchacha_key_ref key, xchacha_seal_result const& sealed);

/// @brief Open a sealing result using its stored nonce (reports errors).
/// @param key Secret key used to seal the message.
/// @param sealed Combined ciphertext and its nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xchacha_key_ref key, xchacha_seal_result const& sealed, std::nothrow_t tag) noexcept;

/// @}

/// @addtogroup potassium_secretbox_xchacha_detached
/// @{

/// @brief Encrypt in detached format with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return Ciphertext and separate MAC.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_ciphertext<xchacha20poly1305> seal_detached(xchacha_key_ref key, std::span<std::byte const> plaintext, xchacha_nonce_ref nonce);

/// @brief Encrypt in detached format with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return Ciphertext and separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_ciphertext<xchacha20poly1305>, errc> seal_detached(xchacha_key_ref key, std::span<std::byte const> plaintext, xchacha_nonce_ref nonce, std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_seal_result<xchacha20poly1305> seal_detached(xchacha_key_ref key, std::span<std::byte const> plaintext);

/// @brief Encrypt in detached format with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_seal_result<xchacha20poly1305>, errc> seal_detached(xchacha_key_ref key, std::span<std::byte const> plaintext, std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] mac_buffer<xchacha20poly1305> seal_detached_into(xchacha_key_ref key,
                                                                                                        std::span<std::byte const> plaintext,
                                                                                                        std::span<std::byte> out,
                                                                                                        xchacha_nonce_ref nonce);

/// @brief Encrypt in detached format into caller storage with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] std::expected<mac_buffer<xchacha20poly1305>, errc> seal_detached_into(xchacha_key_ref key,
                                                                                                                             std::span<std::byte const> plaintext,
                                                                                                                             std::span<std::byte> out,
                                                                                                                             xchacha_nonce_ref nonce,
                                                                                                                             std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] detached_mac_nonce<xchacha20poly1305> seal_detached_into(xchacha_key_ref key,
                                                                                                                          std::span<std::byte const> plaintext,
                                                                                                                          std::span<std::byte> out);

/// @brief Encrypt in detached format into caller storage with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xchacha20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] std::expected<detached_mac_nonce<xchacha20poly1305>, errc> seal_detached_into(xchacha_key_ref key,
                                                                                                                                               std::span<std::byte const> plaintext,
                                                                                                                                               std::span<std::byte> out,
                                                                                                                                               std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into guarded storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_detached(xchacha_key_ref key, std::span<std::byte const> ciphertext, mac_buffer<xchacha20poly1305> const& mac, xchacha_nonce_ref nonce);

/// @brief Authenticate and decrypt detached ciphertext into guarded storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_detached(xchacha_key_ref key,
                                                 std::span<std::byte const> ciphertext,
                                                 mac_buffer<xchacha20poly1305> const& mac,
                                                 xchacha_nonce_ref nonce,
                                                 std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into caller storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
void open_detached_into(xchacha_key_ref key, std::span<std::byte const> ciphertext, mac_buffer<xchacha20poly1305> const& mac, std::span<std::byte> out, xchacha_nonce_ref nonce);

/// @brief Authenticate and decrypt detached ciphertext into caller storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
std::expected<void, errc> open_detached_into(xchacha_key_ref key,
                                             std::span<std::byte const> ciphertext,
                                             mac_buffer<xchacha20poly1305> const& mac,
                                             std::span<std::byte> out,
                                             xchacha_nonce_ref nonce,
                                             std::nothrow_t) noexcept;

/// @}

/// Borrowed key for XSalsa20-Poly1305.
/// @ingroup potassium_secretbox_xsalsa
using xsalsa_key_ref = key_ref<xsalsa20poly1305>;
/// Borrowed nonce for XSalsa20-Poly1305.
/// @ingroup potassium_secretbox_xsalsa
using xsalsa_nonce_ref = nonce_ref<xsalsa20poly1305>;
/// Owning nonce for XSalsa20-Poly1305.
/// @ingroup potassium_secretbox_xsalsa
using xsalsa_nonce_buffer = nonce_buffer<xsalsa20poly1305>;
/// Combined ciphertext and generated nonce for XSalsa20-Poly1305.
/// @ingroup potassium_secretbox_xsalsa
using xsalsa_seal_result = seal_result<xsalsa20poly1305>;

/// @addtogroup potassium_secretbox_xsalsa_combined
/// @{

/// @brief Encrypt in combined format into caller storage with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @throws crypto_error If encryption fails.
void seal_into(xsalsa_key_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out, xsalsa_nonce_ref nonce);

/// @brief Encrypt in combined format into caller storage with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if encryption fails.
std::expected<void, errc> seal_into(xsalsa_key_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out, xsalsa_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into caller storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
void open_into(xsalsa_key_ref key, std::span<std::byte const> ciphertext, std::span<std::byte> out, xsalsa_nonce_ref nonce);

/// @brief Authenticate and decrypt combined ciphertext into caller storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Output is disjoint from all inputs.
/// @pre For ciphertext of at least @c mac_size bytes, output length equals ciphertext length minus @c mac_size.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
std::expected<void, errc> open_into(xsalsa_key_ref key, std::span<std::byte const> ciphertext, std::span<std::byte> out, xsalsa_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format into caller storage with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] xsalsa_nonce_buffer seal_into(xsalsa_key_ref key, std::span<std::byte const> plaintext, std::span<std::byte> out);

/// @brief Encrypt in combined format into caller storage with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for the tag followed by encrypted bytes.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs.
/// @pre Output length equals plaintext length plus @c mac_size.
/// @return Generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the nonce to open the ciphertext")]] std::expected<xsalsa_nonce_buffer, errc> seal_into(xsalsa_key_ref key,
                                                                                                            std::span<std::byte const> plaintext,
                                                                                                            std::span<std::byte> out,
                                                                                                            std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return The authentication tag followed by encrypted message bytes.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
std::vector<std::byte> seal(xsalsa_key_ref key, std::span<std::byte const> plaintext, xsalsa_nonce_ref nonce);

/// @brief Encrypt in combined format with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return The authentication tag followed by encrypted message bytes.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> seal(xsalsa_key_ref key, std::span<std::byte const> plaintext, xsalsa_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Encrypt in combined format with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
xsalsa_seal_result seal(xsalsa_key_ref key, std::span<std::byte const> plaintext);

/// @brief Encrypt in combined format with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @return The combined ciphertext and its generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<xsalsa_seal_result, errc> seal(xsalsa_key_ref key, std::span<std::byte const> plaintext, std::nothrow_t tag) noexcept;

/// @brief Authenticate and decrypt combined ciphertext into guarded storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xsalsa_key_ref key, std::span<std::byte const> ciphertext, xsalsa_nonce_ref nonce);

/// @brief Authenticate and decrypt combined ciphertext into guarded storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Authentication tag followed by encrypted message bytes.
/// @param nonce Nonce used to seal this message.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xsalsa_key_ref key, std::span<std::byte const> ciphertext, xsalsa_nonce_ref nonce, std::nothrow_t tag) noexcept;

/// @brief Open a sealing result using its stored nonce.
/// @param key Secret key used to seal the message.
/// @param sealed Combined ciphertext and its nonce.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If the ciphertext is malformed or fails authentication.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open(xsalsa_key_ref key, xsalsa_seal_result const& sealed);

/// @brief Open a sealing result using its stored nonce (reports errors).
/// @param key Secret key used to seal the message.
/// @param sealed Combined ciphertext and its nonce.
/// @param tag Pass @c std::nothrow to receive errors in the result.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if the ciphertext is malformed or fails authentication.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(xsalsa_key_ref key, xsalsa_seal_result const& sealed, std::nothrow_t tag) noexcept;

/// @}

/// @addtogroup potassium_secretbox_xsalsa_detached
/// @{

/// @brief Encrypt in detached format with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return Ciphertext and separate MAC.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_ciphertext<xsalsa20poly1305> seal_detached(xsalsa_key_ref key, std::span<std::byte const> plaintext, xsalsa_nonce_ref nonce);

/// @brief Encrypt in detached format with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @return Ciphertext and separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_ciphertext<xsalsa20poly1305>, errc> seal_detached(xsalsa_key_ref key, std::span<std::byte const> plaintext, xsalsa_nonce_ref nonce, std::nothrow_t) noexcept;

/// @brief Encrypt in detached format with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// @throws crypto_error If encryption fails.
/// @throws std::bad_alloc If allocation fails.
detached_seal_result<xsalsa20poly1305> seal_detached(xsalsa_key_ref key, std::span<std::byte const> plaintext);

/// @brief Encrypt in detached format with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @return Ciphertext, separate MAC, and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
/// Allocation failures report @c errc::allocation_failed.
std::expected<detached_seal_result<xsalsa20poly1305>, errc> seal_detached(xsalsa_key_ref key, std::span<std::byte const> plaintext, std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with an explicit nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] mac_buffer<xsalsa20poly1305> seal_detached_into(xsalsa_key_ref key,
                                                                                                       std::span<std::byte const> plaintext,
                                                                                                       std::span<std::byte> out,
                                                                                                       xsalsa_nonce_ref nonce);

/// @brief Encrypt in detached format into caller storage with an explicit nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @param nonce Caller-supplied encryption nonce.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre The nonce has never been used for encryption with this key.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC to open the ciphertext")]] std::expected<mac_buffer<xsalsa20poly1305>, errc> seal_detached_into(xsalsa_key_ref key,
                                                                                                                            std::span<std::byte const> plaintext,
                                                                                                                            std::span<std::byte> out,
                                                                                                                            xsalsa_nonce_ref nonce,
                                                                                                                            std::nothrow_t) noexcept;

/// @brief Encrypt in detached format into caller storage with a generated nonce.
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// @throws crypto_error If encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] detached_mac_nonce<xsalsa20poly1305> seal_detached_into(xsalsa_key_ref key,
                                                                                                                         std::span<std::byte const> plaintext,
                                                                                                                         std::span<std::byte> out);

/// @brief Encrypt in detached format into caller storage with a generated nonce (reports errors).
/// @param key Secret key for encryption.
/// @param plaintext Message bytes to encrypt.
/// @param[out] out Destination for encrypted message bytes.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Plaintext length is at most @c algorithm_traits<xsalsa20poly1305>::messagebytes_max.
/// @pre Output is disjoint from all inputs and has the same length as plaintext.
/// @return Separate MAC and generated nonce.
/// The error is @c errc::crypto_failed if encryption fails.
[[nodiscard("Retain the MAC and nonce to open the ciphertext")]] std::expected<detached_mac_nonce<xsalsa20poly1305>, errc> seal_detached_into(xsalsa_key_ref key,
                                                                                                                                              std::span<std::byte const> plaintext,
                                                                                                                                              std::span<std::byte> out,
                                                                                                                                              std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into guarded storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @return Authenticated plaintext in guarded storage.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
/// @throws std::bad_alloc If allocation fails.
secure_buffer open_detached(xsalsa_key_ref key, std::span<std::byte const> ciphertext, mac_buffer<xsalsa20poly1305> const& mac, xsalsa_nonce_ref nonce);

/// @brief Authenticate and decrypt detached ciphertext into guarded storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @return Authenticated plaintext in guarded storage.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
/// Allocation failures report @c errc::allocation_failed.
std::expected<secure_buffer, errc> open_detached(xsalsa_key_ref key, std::span<std::byte const> ciphertext, mac_buffer<xsalsa20poly1305> const& mac, xsalsa_nonce_ref nonce, std::nothrow_t) noexcept;

/// @brief Authenticate and decrypt detached ciphertext into caller storage.
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @throws crypto_error If authentication fails or the ciphertext exceeds the message limit.
void open_detached_into(xsalsa_key_ref key, std::span<std::byte const> ciphertext, mac_buffer<xsalsa20poly1305> const& mac, std::span<std::byte> out, xsalsa_nonce_ref nonce);

/// @brief Authenticate and decrypt detached ciphertext into caller storage (reports errors).
/// @param key Secret key used to seal the message.
/// @param ciphertext Encrypted message bytes.
/// @param mac Separate authentication tag from sealing.
/// @param[out] out Destination for authenticated plaintext.
/// @param nonce Nonce used to seal this message.
/// @note Pass @c std::nothrow as the final argument.
/// @pre Output is disjoint from all inputs and has the same length as ciphertext.
/// @return Success with no value.
/// The error is @c errc::crypto_failed if authentication fails or the ciphertext exceeds the message limit.
std::expected<void, errc> open_detached_into(xsalsa_key_ref key,
                                             std::span<std::byte const> ciphertext,
                                             mac_buffer<xsalsa20poly1305> const& mac,
                                             std::span<std::byte> out,
                                             xsalsa_nonce_ref nonce,
                                             std::nothrow_t) noexcept;

/// @}

}  // namespace potassium::secretbox

// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>

/// @brief Ed25519 signatures and incremental Ed25519ph signatures.
/// @see @ref potassium_sign
export module potassium.sign;

export import potassium.core;
import std;

/// @defgroup potassium_sign Signatures
/// @brief Sign messages with a private key and verify with the matching public key.
///
/// Use @ref potassium_sign_keys to generate the signing key pair.
/// Choose @ref potassium_sign_message for one-shot Ed25519 or @ref potassium_sign_prehash for multipart Ed25519ph.
/// The two variants use different signing schemes and require the corresponding verification API.

/// @defgroup potassium_sign_keys Signing keys
/// @ingroup potassium_sign
/// @brief Generate signing keys or extract the public key or seed from an existing signing key.

/// @defgroup potassium_sign_message One-shot Ed25519
/// @ingroup potassium_sign
/// @brief Sign or verify a complete message.
///
/// Combined signed messages start with the signature and carry the original message after it.
/// Detached signatures are stored or transmitted separately.

/// @defgroup potassium_sign_prehash Multipart Ed25519ph
/// @ingroup potassium_sign
/// @brief Sign or verify a message supplied in chunks.
///
/// Start a @ref potassium::sign::prehash operation and feed the message bytes in order.
/// Finalizing closes the operation and wipes the state.
/// To reuse the allocation, call @ref potassium::sign::prehash::close_for_reuse on the moved operation and pass the returned handle to the next operation.

export namespace potassium::sign
{
/// @addtogroup potassium_sign
/// @{

/// @struct potassium::sign::ed25519
/// @brief Ed25519 signature algorithm and signing key-pair tag.
struct ed25519;
/// @struct potassium::sign::ed25519ph
/// @brief Ed25519ph signature algorithm tag for multipart messages.
struct ed25519ph;
/// @struct potassium::sign::signing_key_tag
/// @brief Confidential Ed25519 signing key purpose.
struct signing_key_tag;
/// @struct potassium::sign::seed_tag
/// @brief Confidential Ed25519 key-pair seed purpose.
struct seed_tag;
/// @}
}  // namespace potassium::sign

export namespace potassium
{
/// Encoded Ed25519 key and signature lengths.
template <>
struct algorithm_traits<sign::ed25519>
{
    /// Encoded verification key length in bytes.
    static constexpr std::size_t public_key_size = crypto_sign_ed25519_PUBLICKEYBYTES;
    /// Encoded signing key length in bytes.
    static constexpr std::size_t secret_key_size = crypto_sign_ed25519_SECRETKEYBYTES;
    /// Key-pair seed length in bytes.
    static constexpr std::size_t seed_size = crypto_sign_ed25519_SEEDBYTES;
    /// Detached signature length in bytes.
    static constexpr std::size_t signature_size = crypto_sign_ed25519_BYTES;
    /// Maximum message length for one-shot signing.
    static constexpr std::size_t messagebytes_max = crypto_sign_ed25519_MESSAGEBYTES_MAX;
};

/// Encoded Ed25519ph signature length.
template <>
struct algorithm_traits<sign::ed25519ph>
{
    /// Detached signature length in bytes.
    static constexpr std::size_t signature_size = crypto_sign_ed25519_BYTES;
};

/// Storage extent for an Ed25519 signing key.
template <>
struct key_traits<sign::signing_key_tag>
{
    /// Signing key length in bytes.
    static constexpr std::size_t size = algorithm_traits<sign::ed25519>::secret_key_size;
};

/// Storage extent and random generator for an Ed25519 seed.
template <>
struct key_traits<sign::seed_tag>
{
    /// Generator for a fresh seed.
    using generator = random_key_generator;
    /// Seed length in bytes.
    static constexpr std::size_t size = algorithm_traits<sign::ed25519>::seed_size;
};
}  // namespace potassium

/// @brief Ed25519 key-pair generation, signing, and verification.
/// @see @ref potassium_sign
export namespace potassium::sign
{
/// @addtogroup potassium_sign_keys
/// @{

/// Borrowed private signing key.
using signing_key_ref = key_ref<signing_key_tag>;
/// Borrowed public verification key.
using verification_key_ref = public_key_ref<ed25519>;

/// @ingroup potassium_sign_message
/// @brief Copyable wire representation of a signature.
/// @tparam A Signature algorithm tag.
template <class A>
struct signature_buffer
{
    /// Signature bytes in transmission order.
    std::array<std::byte, algorithm_traits<A>::signature_size> storage{};

    /// @return Writable bytes for importing a signature from the wire.
    constexpr std::span<std::byte, algorithm_traits<A>::signature_size> bytes() & noexcept { return storage; }

    /// @return Read-only signature bytes.
    constexpr std::span<std::byte const, algorithm_traits<A>::signature_size> bytes() const& noexcept { return storage; }

    /// Borrowing requires a live lvalue owner.
    std::span<std::byte const, algorithm_traits<A>::signature_size> bytes() const&& = delete;
};

/// @ingroup potassium_sign_message
/// A one-shot Ed25519 signature.
using signature = signature_buffer<ed25519>;
/// @ingroup potassium_sign_prehash
/// A multipart Ed25519ph signature verified with @ref prehash.
using prehash_signature = signature_buffer<ed25519ph>;

/// Matching verification key and guarded signing key.
struct keypair
{
    /// Publishable verification key.
    potassium::public_key<ed25519> public_key;
    /// Private signing key in guarded memory.
    potassium::secret_key<signing_key_tag> secret_key;

    /// Generate a random key pair directly in its final storage.
    /// @throws std::bad_alloc If allocation fails.
    /// @throws crypto_error If key generation fails.
    keypair();

    /// Allocate storage for a key pair to populate later.
    /// @pre Populate both halves with a matching pair before use.
    /// @throws std::bad_alloc If allocation fails.
    explicit keypair(for_overwrite_t);
};

/// @brief Generate a random key pair into caller-owned storage.
/// @param[out] pub Generated verification key.
/// @param[out] secret Generated private signing key.
/// @pre The destinations are disjoint.
/// @note On cryptographic failure, the private signing key destination is wiped.
/// @return Success, or @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<ed25519>& pub, key_out<signing_key_tag> secret, std::nothrow_t) noexcept;

/// @brief Generate a random key pair into caller-owned storage.
/// @param[out] pub Generated verification key.
/// @param[out] secret Generated private signing key.
/// @pre The destinations are disjoint.
/// @note On cryptographic failure, the private signing key destination is wiped.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<ed25519>& pub, key_out<signing_key_tag> secret);

/// @brief Derive a key pair deterministically from a confidential seed into caller-owned storage.
/// @param[out] pub Generated verification key.
/// @param[out] secret Generated private signing key.
/// @param seed Confidential seed that determines the key pair.
/// @pre The destinations are disjoint from one another and from the seed.
/// @note On cryptographic failure, the private signing key destination is wiped.
/// @return Success, or @c errc::crypto_failed if key generation fails.
std::expected<void, errc> generate_keypair_into(public_key<ed25519>& pub, key_out<signing_key_tag> secret, key_ref<seed_tag> seed, std::nothrow_t) noexcept;

/// @brief Derive a key pair deterministically from a confidential seed into caller-owned storage.
/// @param[out] pub Generated verification key.
/// @param[out] secret Generated private signing key.
/// @param seed Confidential seed that determines the key pair.
/// @pre The destinations are disjoint from one another and from the seed.
/// @note On cryptographic failure, the private signing key destination is wiped.
/// @throws crypto_error If key generation fails.
void generate_keypair_into(public_key<ed25519>& pub, key_out<signing_key_tag> secret, key_ref<seed_tag> seed);

/// @brief Generate a random key pair with a guarded signing key.
/// @return The generated key pair, or @c errc::crypto_failed if key generation fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<keypair, errc> generate_keypair(std::nothrow_t) noexcept;

/// @brief Generate a random key pair with a guarded signing key.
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

/// @brief Extract the public key encoded in an Ed25519 signing key.
/// @param key Private Ed25519 signing key.
/// @return The encoded verification key, or @c errc::crypto_failed if verification key extraction fails.
std::expected<public_key<ed25519>, errc> public_key_from_secret_key(signing_key_ref key, std::nothrow_t) noexcept;

/// @brief Extract the public key encoded in an Ed25519 signing key.
/// @param key Private Ed25519 signing key.
/// @return The encoded verification key.
/// @throws crypto_error If verification key extraction fails.
public_key<ed25519> public_key_from_secret_key(signing_key_ref key);

/// @brief Extract the seed encoded in an Ed25519 signing key.
/// @param key Private Ed25519 signing key.
/// @param[out] out Confidential seed destination.
/// @pre The output is disjoint from the signing key.
/// @note On cryptographic failure, the seed destination is wiped.
/// @return Success, or @c errc::crypto_failed if seed extraction fails.
std::expected<void, errc> seed_from_secret_key_into(signing_key_ref key, key_out<seed_tag> out, std::nothrow_t) noexcept;

/// @brief Extract the seed encoded in an Ed25519 signing key.
/// @param key Private Ed25519 signing key.
/// @param[out] out Confidential seed destination.
/// @pre The output is disjoint from the signing key.
/// @note On cryptographic failure, the seed destination is wiped.
/// @throws crypto_error If seed extraction fails.
void seed_from_secret_key_into(signing_key_ref key, key_out<seed_tag> out);

/// @brief Extract the seed encoded in an Ed25519 signing key into guarded storage.
/// @param key Private Ed25519 signing key.
/// @return The seed in guarded storage, or @c errc::crypto_failed if seed extraction fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<secret_key<seed_tag>, errc> seed_from_secret_key(signing_key_ref key, std::nothrow_t) noexcept;

/// @brief Extract the seed encoded in an Ed25519 signing key into guarded storage.
/// @param key Private Ed25519 signing key.
/// @return The seed in guarded storage.
/// @throws crypto_error If seed extraction fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
secret_key<seed_tag> seed_from_secret_key(signing_key_ref key);

/// @}

/// @addtogroup potassium_sign_message
/// @{

/// @brief Write the Ed25519 signature followed by the message bytes.
/// @param key Private Ed25519 signing key.
/// @param message The message bytes covered by the signature.
/// @param[out] out Signed message destination.
/// @pre The message length is at most `algorithm_traits<ed25519>::messagebytes_max`.
/// @pre The output is disjoint from all inputs and has exactly `message.size() + algorithm_traits<ed25519>::signature_size` bytes.
/// @return Success, or @c errc::crypto_failed if signing fails.
std::expected<void, errc> sign_into(signing_key_ref key, std::span<std::byte const> message, std::span<std::byte> out, std::nothrow_t) noexcept;

/// @brief Write the Ed25519 signature followed by the message bytes.
/// @param key Private Ed25519 signing key.
/// @param message The message bytes covered by the signature.
/// @param[out] out Signed message destination.
/// @pre The message length is at most `algorithm_traits<ed25519>::messagebytes_max`.
/// @pre The output is disjoint from all inputs and has exactly `message.size() + algorithm_traits<ed25519>::signature_size` bytes.
/// @throws crypto_error If signing fails.
void sign_into(signing_key_ref key, std::span<std::byte const> message, std::span<std::byte> out);

/// @brief Return the Ed25519 signature followed by the message bytes.
/// @param key Private Ed25519 signing key.
/// @param message The message bytes covered by the signature.
/// @pre The message length is at most `algorithm_traits<ed25519>::messagebytes_max`.
/// @return The signature followed by the message, or @c errc::crypto_failed if signing fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<std::vector<std::byte>, errc> sign(signing_key_ref key, std::span<std::byte const> message, std::nothrow_t) noexcept;

/// @brief Return the Ed25519 signature followed by the message bytes.
/// @param key Private Ed25519 signing key.
/// @param message The message bytes covered by the signature.
/// @pre The message length is at most `algorithm_traits<ed25519>::messagebytes_max`.
/// @return The signature followed by the message.
/// @throws crypto_error If signing fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
std::vector<std::byte> sign(signing_key_ref key, std::span<std::byte const> message);

/// @brief Verify an Ed25519 signed message and copy the message to the destination.
/// @param key Public Ed25519 verification key.
/// @param signed_message Ed25519 signature followed by the original message.
/// @param[out] out Verified message destination.
/// @pre The output is disjoint from all inputs and, for a valid signed message length, has exactly `signed_message.size() - algorithm_traits<ed25519>::signature_size` bytes.
/// @note Verification failure may clear the output.
/// @return Success, or @c errc::crypto_failed if verification fails or the signed message length is invalid.
std::expected<void, errc> open_into(verification_key_ref key, std::span<std::byte const> signed_message, std::span<std::byte> out, std::nothrow_t) noexcept;

/// @brief Verify an Ed25519 signed message and copy the message to the destination.
/// @param key Public Ed25519 verification key.
/// @param signed_message Ed25519 signature followed by the original message.
/// @param[out] out Verified message destination.
/// @pre The output is disjoint from all inputs and, for a valid signed message length, has exactly `signed_message.size() - algorithm_traits<ed25519>::signature_size` bytes.
/// @note Verification failure may clear the output.
/// @throws crypto_error If verification fails or the signed message length is invalid.
void open_into(verification_key_ref key, std::span<std::byte const> signed_message, std::span<std::byte> out);

/// @brief Verify an Ed25519 signed message and return the message in guarded storage.
/// @param key Public Ed25519 verification key.
/// @param signed_message Ed25519 signature followed by the original message.
/// @return The verified message in guarded storage, or @c errc::crypto_failed if verification fails or the signed message length is invalid.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<secure_buffer, errc> open(verification_key_ref key, std::span<std::byte const> signed_message, std::nothrow_t) noexcept;

/// @brief Verify an Ed25519 signed message and return the message in guarded storage.
/// @param key Public Ed25519 verification key.
/// @param signed_message Ed25519 signature followed by the original message.
/// @return The verified message in guarded storage.
/// @throws crypto_error If verification fails or the signed message length is invalid.
/// @throws std::bad_alloc If required storage cannot be allocated.
secure_buffer open(verification_key_ref key, std::span<std::byte const> signed_message);

/// @brief Sign a message and return a separate Ed25519 signature.
/// @param key Private Ed25519 signing key.
/// @param message The message bytes covered by the signature.
/// @pre The message length is at most `algorithm_traits<ed25519>::messagebytes_max`.
/// @return The detached Ed25519 signature, or @c errc::crypto_failed if signing fails.
std::expected<signature, errc> sign_detached(signing_key_ref key, std::span<std::byte const> message, std::nothrow_t) noexcept;

/// @brief Sign a message and return a separate Ed25519 signature.
/// @param key Private Ed25519 signing key.
/// @param message The message bytes covered by the signature.
/// @pre The message length is at most `algorithm_traits<ed25519>::messagebytes_max`.
/// @return The detached Ed25519 signature.
/// @throws crypto_error If signing fails.
signature sign_detached(signing_key_ref key, std::span<std::byte const> message);

/// @brief Verify a detached Ed25519 signature against its message.
/// @param key Public Ed25519 verification key.
/// @param message The message bytes covered by the signature.
/// @param sig The detached signature to verify.
/// @return Success, or @c errc::crypto_failed if verification fails or the message is too long.
std::expected<void, errc> verify_detached(verification_key_ref key, std::span<std::byte const> message, signature const& sig, std::nothrow_t) noexcept;

/// @brief Verify a detached Ed25519 signature against its message.
/// @param key Public Ed25519 verification key.
/// @param message The message bytes covered by the signature.
/// @param sig The detached signature to verify.
/// @throws crypto_error If verification fails or the message is too long.
void verify_detached(verification_key_ref key, std::span<std::byte const> message, signature const& sig);

/// @}

/// @addtogroup potassium_sign_prehash
/// @{

/// Backend state type for caller-provided Ed25519ph storage.
using state_type = crypto_sign_ed25519ph_state;

/// Immobile, inline storage that can back an Ed25519ph operation.
class inplace_state
{
public:
    inplace_state() = default;
    inplace_state(inplace_state const&) = delete;
    inplace_state& operator=(inplace_state const&) = delete;
    /// Wipe the state before releasing its storage.
    ~inplace_state();

    /// @return State to lend to a state_storage handle.
    state_type& get() & noexcept { return state_; }

private:
    state_type state_{};
};

/// Move-only handle to idle Ed25519ph state storage.
class state_storage
{
public:
    /// Allocate state in guarded memory.
    /// @throws std::bad_alloc If allocation fails.
    state_storage();

    /// Wipe and borrow preallocated state from inline storage or a custom owner.
    /// @pre The state outlives the handle and any operation that takes ownership of it.
    /// @pre The state is reserved for exclusive use by this handle and its successors.
    explicit state_storage(state_type& state) noexcept;

    /// Transfer storage and empty the source handle.
    state_storage(state_storage&& other) noexcept;
    /// Release the current storage and take storage from the source handle.
    state_storage& operator=(state_storage&& other) noexcept;

    /// @return Whether this handle holds storage for a new operation.
    [[nodiscard]] explicit operator bool() const noexcept;

private:
    friend class prehash;
    using guarded_state = std::indirect<state_type, allocator<state_type>>;
    std::variant<std::monostate, guarded_state, std::reference_wrapper<state_type>> storage_;

    state_type& get() noexcept;
};

/// Move-only Ed25519ph operation for signing or verifying a multipart message.
class prehash
{
public:
    /// Transfer state and close the source.
    prehash(prehash&& other) noexcept;
    /// Wipe the previous state and take the source state.
    prehash& operator=(prehash&& other) noexcept;
    /// Close the operation and wipe its state.
    ~prehash();

    /// @brief Add the next chunk to an active operation.
    /// @param chunk The next bytes of the message, in order.
    /// @pre The chunk is disjoint from the operation state.
    /// @note A backend error closes the operation and wipes its state.
    /// @return Success, or @c errc::crypto_failed if the operation is closed or updating the state fails.
    std::expected<void, errc> update(std::span<std::byte const> chunk, std::nothrow_t) noexcept;

    /// @brief Add the next chunk to an active operation.
    /// @param chunk The next bytes of the message, in order.
    /// @pre The chunk is disjoint from the operation state.
    /// @note A backend error closes the operation and wipes its state.
    /// @throws crypto_error If the operation is closed or updating the state fails.
    void update(std::span<std::byte const> chunk);

    /// @brief Sign the accumulated message and wipe its state.
    /// @param key Private Ed25519 signing key.
    /// @pre The signing key is disjoint from the operation state.
    /// @note Finalization wipes the state even if signing fails.
    /// @return The detached Ed25519ph signature, or @c errc::crypto_failed if the operation is closed or signing fails.
    std::expected<prehash_signature, errc> finish_sign(signing_key_ref key, std::nothrow_t) noexcept;

    /// @brief Sign the accumulated message and wipe its state.
    /// @param key Private Ed25519 signing key.
    /// @pre The signing key is disjoint from the operation state.
    /// @note Finalization wipes the state even if signing fails.
    /// @return The detached Ed25519ph signature.
    /// @throws crypto_error If the operation is closed or signing fails.
    prehash_signature finish_sign(signing_key_ref key);

    /// @brief Verify the accumulated message and wipe its state, including on verification failure.
    /// @param key Public Ed25519 verification key.
    /// @param sig The detached signature to verify.
    /// @pre The verification key and signature are disjoint from the operation state.
    /// @return Success, or @c errc::crypto_failed if the operation is closed or verification fails.
    std::expected<void, errc> finish_verify(verification_key_ref key, prehash_signature const& sig, std::nothrow_t) noexcept;

    /// @brief Verify the accumulated message and wipe its state, including on verification failure.
    /// @param key Public Ed25519 verification key.
    /// @param sig The detached signature to verify.
    /// @pre The verification key and signature are disjoint from the operation state.
    /// @throws crypto_error If the operation is closed or verification fails.
    void finish_verify(verification_key_ref key, prehash_signature const& sig);

    /// Close the operation, wipe its state and return the storage for another operation.
    /// Also works after finalization.
    /// @return An empty handle if the storage was already moved out.
    [[nodiscard]] state_storage close_for_reuse() && noexcept;

private:
    /// @cond INTERNAL
    friend std::expected<prehash, errc> start_prehash(state_storage&& storage, std::nothrow_t) noexcept;
    /// @endcond
    explicit prehash(state_storage&& storage) noexcept;
    void close() noexcept;

    state_storage storage_;
    bool active_ = true;
};

/// @brief Start an Ed25519ph operation with guarded storage.
/// @return An active Ed25519ph operation, or @c errc::crypto_failed if state initialization fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<prehash, errc> start_prehash(std::nothrow_t) noexcept;

/// @brief Start an Ed25519ph operation with guarded storage.
/// @return An active Ed25519ph operation.
/// @throws crypto_error If state initialization fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
prehash start_prehash();

/// @brief Start an Ed25519ph operation with the supplied storage handle.
/// @param storage Idle storage consumed by initialization.
/// @return An active Ed25519ph operation, or @c errc::crypto_failed if the storage handle is empty or state initialization fails.
std::expected<prehash, errc> start_prehash(state_storage&& storage, std::nothrow_t) noexcept;

/// @brief Start an Ed25519ph operation with the supplied storage handle.
/// @param storage Idle storage consumed by initialization.
/// @return An active Ed25519ph operation.
/// @throws crypto_error If the storage handle is empty or state initialization fails.
prehash start_prehash(state_storage&& storage);
/// @}
}  // namespace potassium::sign

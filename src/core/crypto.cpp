// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.core:crypto;
import :memory;
import std;

/// @defgroup potassium_keys Typed keys
/// @ingroup potassium_core
/// @brief Owning key storage, borrowed input and output views, and key generation.

/// @defgroup potassium_encryption_types Encryption types
/// @ingroup potassium_core
/// @brief Shared algorithm traits, public keys, nonce helpers, and detached results.

namespace potassium::detail
{
template <class Traits>
concept AuthenticatedEncryptionTraits = requires
{
    typename std::integral_constant<std::size_t, Traits::nonce_size>;
    typename std::integral_constant<std::size_t, Traits::mac_size>;
    typename std::integral_constant<std::size_t, Traits::messagebytes_max>;
};

template <class Traits>
concept HasPublicKeySize = requires { typename std::integral_constant<std::size_t, Traits::public_key_size>; };
}  // namespace potassium::detail

export namespace potassium
{
/// @ingroup potassium_core
/// Initialize libpotassium and libsodium.
/// @return True on success, including if already initialized, or false on failure.
bool init(std::nothrow_t const&) noexcept;
/// @ingroup potassium_core
/// Initialize libpotassium and libsodium.
/// @throws std::runtime_error If initialization fails.
void init();

/// @ingroup potassium_core
/// Operational failures returned by the nonthrowing API.
enum class errc
{
    /// The cryptographic operation failed, for example because authentication failed.
    crypto_failed,
    /// The requested output storage could not be allocated.
    allocation_failed,
};

/// @ingroup potassium_core
/// Exception raised when a cryptographic operation fails, including authentication failure.
class crypto_error : public std::runtime_error
{
public:
    /// Constructs an exception with a generic diagnostic.
    crypto_error();
};

/// @ingroup potassium_core
/// @brief Throw the exception corresponding to a nonthrowing operation's error.
/// @param error Failure reported by a nonthrowing operation.
/// @throws std::bad_alloc For errc::allocation_failed.
/// @throws crypto_error For errc::crypto_failed.
[[noreturn]] void throw_error(errc error);
/// @ingroup potassium_core
/// @brief Fill a byte range using the cryptographically secure random generator.
/// @param[out] bytes Destination for the random bytes.
void random_fill(std::span<std::byte> bytes) noexcept;

/// @ingroup potassium_core
/// Generate a uniformly distributed 32-bit unsigned integer.
std::uint32_t random_uint32() noexcept;

/// @ingroup potassium_core
/// Generate an unbiased integer below @p upper_bound. Returns zero for bounds of zero or one.
std::uint32_t random_uniform(std::uint32_t upper_bound) noexcept;

/// @ingroup potassium_core
/// Reseed or reopen the process-wide generator if its implementation supports it.
/// @anchor potassium_random_stir
/// @pre No other thread is using the generator.
void random_stir() noexcept;

/// @ingroup potassium_core
/// Release resources held by the process-wide generator.
/// Call @ref potassium_random_stir "random_stir" before resuming use of the generator.
/// @note This best-effort cleanup operation is an explicit exception to the paired error-overload rule.
/// It has only a nonthrowing overload and returns a discardable status.
/// @pre No other thread is using the generator.
/// @return True on success, or false if the generator reports failure.
bool random_close(std::nothrow_t) noexcept;

/// @ingroup potassium_memory
/// @brief Securely overwrite a byte range with zeros.
/// @param[out] bytes Storage to overwrite.
void wipe(std::span<std::byte> bytes) noexcept;
/// @ingroup potassium_encryption_types
/// Compile-time dimensions and limits of an algorithm.
/// @tparam A Algorithm identity tag.
template <class A>
struct algorithm_traits;

/// @ingroup potassium_encryption_types
/// Traits providing compile-time byte sizes and the message limit for secret-key authenticated encryption.
template <class Traits>
concept SecretKeyAlgorithmTraits = detail::AuthenticatedEncryptionTraits<Traits> && requires { typename std::integral_constant<std::size_t, Traits::key_size>; };

/// @ingroup potassium_encryption_types
/// Traits providing compile-time byte sizes and the message limit for public-key authenticated encryption.
template <class Traits>
concept PublicKeyAlgorithmTraits = detail::AuthenticatedEncryptionTraits<Traits> && detail::HasPublicKeySize<Traits> && requires {
    typename std::integral_constant<std::size_t, Traits::secret_key_size>;
    typename std::integral_constant<std::size_t, Traits::seed_size>;
    typename std::integral_constant<std::size_t, Traits::precomputed_key_size>;
};

/// @ingroup potassium_encryption_types
/// Algorithm tag whose @ref potassium::algorithm_traits satisfy either authenticated-encryption trait contract.
template <class A>
concept Algorithm = SecretKeyAlgorithmTraits<algorithm_traits<A>> || PublicKeyAlgorithmTraits<algorithm_traits<A>>;

/// @ingroup potassium_encryption_types
/// Algorithm permitting randomly generated nonces unless its traits explicitly disable them.
template <class A>
concept RandomNonceAlgorithm = Algorithm<A> && (!requires { algorithm_traits<A>::random_nonce_enabled; } || algorithm_traits<A>::random_nonce_enabled);

/// @ingroup potassium_keys
/// Define size in bytes and optionally a default generator type for a confidential key purpose.
/// @tparam KeyTag Tag identifying the purpose of the key.
template <class KeyTag>
struct key_traits;

/// @ingroup potassium_keys
/// Shortcut for the size in bytes of a key purpose. @c key_traits<KeyTag>::size
/// @tparam KeyTag Tag identifying the purpose of the key.
template <class KeyTag>
constexpr inline auto key_size_v = key_traits<KeyTag>::size;

/// @ingroup potassium_keys
/// Select all-zero key bytes.
struct zero_t
{
    /// Construct the all-zero initialization tag.
    explicit constexpr zero_t() = default;
};

/// @ingroup potassium_keys
/// Request a key initialized to all zero bytes.
inline constexpr zero_t zero{};

/// @ingroup potassium_keys
/// Select storage whose contents the caller will fully overwrite.
struct for_overwrite_t
{
    /// Construct the overwrite initialization tag.
    explicit constexpr for_overwrite_t() = default;
};

/// @ingroup potassium_keys
/// Request key storage for immediate full overwrite.
inline constexpr for_overwrite_t for_overwrite{};

/// @ingroup potassium_keys
/// A generator writes the entire destination on success and may throw on failure.
template <class G, class KeyTag>
concept KeyGenerator = requires(G&& generate, std::span<std::byte, key_traits<KeyTag>::size> out)
{
    { std::forward<G>(generate)(std::move(out)) } -> std::same_as<void>;
};

/// @ingroup potassium_keys
/// Generates a key for purposes that accept uniformly random bytes.
struct random_key_generator
{
    /// Fill the destination with cryptographically secure random bytes.
    void operator()(std::span<std::byte> out) const noexcept { random_fill(out); }
};

/// @ingroup potassium_core
/// Confidential seed purpose for deterministic random data.
struct random_seed_tag;

/// @ingroup potassium_core
/// Storage extent and random generator for a deterministic random seed.
template <>
struct key_traits<random_seed_tag>
{
    /// Generates a fresh seed.
    using generator = random_key_generator;
    /// Seed length in bytes.
    static constexpr std::size_t size = 32;
};

/// @ingroup potassium_keys
/// Read-only borrowed key. @pre The source storage outlives every use.
template <class KeyTag>
class key_ref
{
public:
    /// Fixed-size read-only view of the underlying bytes.
    using span_type = std::span<std::byte const, key_traits<KeyTag>::size>;

    /// @param bytes Caller-owned key material.
    /// @pre The key storage outlives every use of the view.
    explicit constexpr key_ref(span_type bytes) noexcept
        : bytes_(bytes)
    {
    }

    /// Reject temporary arrays to keep the borrowed view valid.
    template <class Byte>
    key_ref(std::array<Byte, span_type::extent> const&&) = delete ("A temporary array cannot back a borrowed view");
    /// Reject temporary arrays to keep the borrowed view valid.
    template <std::size_t N>
    key_ref(std::byte const (&&)[N]) = delete ("A temporary array cannot back a borrowed view");

    /// @return The borrowed byte range.
    constexpr span_type bytes() const noexcept { return bytes_; }

private:
    span_type bytes_;
};

/// @ingroup potassium_core
/// Fill a destination with deterministic pseudorandom bytes derived from a seed.
/// Each call starts at the beginning of the sequence for that seed.
/// @pre The destination does not overlap the seed and holds at most 2^38 bytes.
void random_fill(std::span<std::byte> bytes, key_ref<random_seed_tag> seed) noexcept;

/// @ingroup potassium_encryption_types
/// Read-only borrowed nonce. @pre The source storage outlives every use.
template <Algorithm A>
class nonce_ref
{
public:
    /// Fixed-size read-only view of the underlying bytes.
    using span_type = std::span<std::byte const, algorithm_traits<A>::nonce_size>;

    /// @param bytes Caller-owned nonce bytes.
    /// @pre The nonce storage outlives every use of the view.
    explicit constexpr nonce_ref(span_type bytes) noexcept
        : bytes_(bytes)
    {
    }

    /// Reject temporary arrays to keep the borrowed view valid.
    template <class Byte>
    nonce_ref(std::array<Byte, span_type::extent> const&&) = delete ("A temporary array cannot back a borrowed view");
    /// Reject temporary arrays to keep the borrowed view valid.
    template <std::size_t N>
    nonce_ref(std::byte const (&&)[N]) = delete ("A temporary array cannot back a borrowed view");

    /// @return The borrowed byte range.
    constexpr span_type bytes() const noexcept { return bytes_; }

private:
    span_type bytes_;
};

/// @ingroup potassium_memory
/// Fixed-length guarded storage. The allocator wipes released bytes.
class secure_buffer
{
    std::vector<std::byte, allocator<std::byte>> storage_;

public:
    /// @brief Allocate a zero-initialized guarded buffer.
    /// @param size Number of bytes in the buffer.
    /// @throws std::bad_alloc If allocation fails.
    /// @throws std::length_error If the requested size exceeds the container's capacity limit.
    explicit secure_buffer(std::size_t size);
    /// Transfers ownership of the guarded storage.
    secure_buffer(secure_buffer&&) noexcept = default;
    /// Releases the current storage and takes ownership of the source storage.
    secure_buffer& operator=(secure_buffer&&) noexcept = default;

    /// @return Writable bytes in the guarded allocation.
    std::span<std::byte> bytes() & noexcept { return storage_; }

    /// @return Read-only bytes in the guarded allocation.
    std::span<std::byte const> bytes() const& noexcept { return storage_; }

    /// Borrowing requires a live lvalue owner.
    std::span<std::byte const> bytes() const&& = delete;
};

/// @ingroup potassium_encryption_types
/// Copyable public nonce imported from wire bytes or returned by generate_nonce.
template <Algorithm A>
class nonce_buffer
{
public:
    /// Nonce bytes in transmission order.
    std::array<std::byte, algorithm_traits<A>::nonce_size> storage;

    /// Copy an explicitly supplied nonce.
    explicit constexpr nonce_buffer(typename nonce_ref<A>::span_type bytes) noexcept { std::ranges::copy(bytes, storage.begin()); }

    /// @pre The owner remains alive while the view is in use.
    nonce_ref<A> ref() const& noexcept { return nonce_ref<A>{storage}; }

    /// Borrowing requires a live lvalue owner.
    nonce_ref<A> ref() && = delete;
    /// Borrowing requires a live lvalue owner.
    nonce_ref<A> ref() const&& = delete;

    /// @return A read-only view valid for the lifetime of this nonce.
    operator nonce_ref<A>() const& noexcept { return ref(); }

    /// Borrowing requires a live lvalue owner.
    operator nonce_ref<A>() && = delete;
    /// Borrowing requires a live lvalue owner.
    operator nonce_ref<A>() const&& = delete;
};

/// @ingroup potassium_encryption_types
/// Copyable public authentication tag for a detached ciphertext.
template <Algorithm A>
struct mac_buffer
{
    /// MAC bytes in transmission order.
    std::array<std::byte, algorithm_traits<A>::mac_size> storage{};

    /// @return Writable bytes for importing a MAC from the wire.
    constexpr std::span<std::byte, algorithm_traits<A>::mac_size> bytes() & noexcept { return storage; }

    /// @return Read-only bytes of the MAC.
    constexpr std::span<std::byte const, algorithm_traits<A>::mac_size> bytes() const& noexcept { return storage; }

    /// Borrowing requires a live lvalue owner.
    std::span<std::byte const, algorithm_traits<A>::mac_size> bytes() const&& = delete;
};

/// @ingroup potassium_encryption_types
/// Detached ciphertext and its authentication tag.
template <Algorithm A>
struct detached_ciphertext
{
    /// Encrypted message bytes.
    std::vector<std::byte> ciphertext;
    /// Authentication tag for the ciphertext.
    mac_buffer<A> mac;
};

/// @ingroup potassium_encryption_types
/// Detached ciphertext with its authentication tag and generated nonce.
template <Algorithm A>
struct detached_seal_result
{
    /// Encrypted message bytes.
    std::vector<std::byte> ciphertext;
    /// Authentication tag for the ciphertext.
    mac_buffer<A> mac;
    /// Generated encryption nonce.
    nonce_buffer<A> nonce;
};

/// @ingroup potassium_encryption_types
/// Authentication tag and generated nonce for caller-owned ciphertext.
template <Algorithm A>
struct detached_mac_nonce
{
    /// Authentication tag for the ciphertext.
    mac_buffer<A> mac;
    /// Generated encryption nonce.
    nonce_buffer<A> nonce;
};

/// @ingroup potassium_encryption_types
/// Read-only borrowed public key. @pre The source storage outlives every use.
template <class A>
    requires detail::HasPublicKeySize<algorithm_traits<A>>
class public_key_ref
{
public:
    /// Fixed-size read-only view of the underlying bytes.
    using span_type = std::span<std::byte const, algorithm_traits<A>::public_key_size>;

    /// @param bytes Caller-owned public key bytes.
    /// @pre The public key storage outlives every use of the view.
    explicit constexpr public_key_ref(span_type bytes) noexcept
        : bytes_(bytes)
    {
    }

    /// Reject temporary arrays to keep the borrowed view valid.
    template <class Byte>
    public_key_ref(std::array<Byte, span_type::extent> const&&) = delete ("A temporary array cannot back a borrowed view");
    /// Reject temporary arrays to keep the borrowed view valid.
    template <std::size_t N>
    public_key_ref(std::byte const (&&)[N]) = delete ("A temporary array cannot back a borrowed view");

    /// @return The borrowed byte range.
    constexpr span_type bytes() const noexcept { return bytes_; }

private:
    span_type bytes_;
};

/// @ingroup potassium_encryption_types
/// Copyable public key. Default initialization yields zero bytes.
template <class A>
    requires detail::HasPublicKeySize<algorithm_traits<A>>
class public_key
{
public:
    /// Public key bytes in transmission order.
    std::array<std::byte, algorithm_traits<A>::public_key_size> storage{};

    /// @pre The owner remains alive while the view is in use.
    public_key_ref<A> ref() const& noexcept { return public_key_ref<A>{storage}; }

    /// Borrowing requires a live lvalue owner.
    public_key_ref<A> ref() && = delete;
    /// Borrowing requires a live lvalue owner.
    public_key_ref<A> ref() const&& = delete;

    /// @return A read-only view valid for the lifetime of this public key.
    operator public_key_ref<A>() const& noexcept { return ref(); }

    /// Borrowing requires a live lvalue owner.
    operator public_key_ref<A>() && = delete;
    /// Borrowing requires a live lvalue owner.
    operator public_key_ref<A>() const&& = delete;
};

/// @ingroup potassium_keys
/// A generator writes a matching public and private key into both destinations or throws.
template <class G, class A>
concept KeyPairGenerator = requires(G&& generate, public_key<A>& pub, std::span<std::byte, algorithm_traits<A>::secret_key_size> secret)
{
    { std::forward<G>(generate)(pub, std::move(secret)) } -> std::same_as<void>;
};

namespace detail
{
template <class KeyTag>
concept HasDefaultKeyGenerator = std::default_initializable<typename key_traits<KeyTag>::generator> && KeyGenerator<typename key_traits<KeyTag>::generator, KeyTag>;
}

/// @ingroup potassium_keys
/// Immobile stack key, wiped on destruction.
template <class KeyTag>
class key_buffer_storage
{
    std::array<std::byte, key_traits<KeyTag>::size> storage_;

public:
    /// Writable destination for key generation or derivation.
    std::span<std::byte, key_traits<KeyTag>::size> writable_bytes() & noexcept { return storage_; }

    /// Generate directly in the stack buffer using the key purpose's generator.
    key_buffer_storage()
        requires detail::HasDefaultKeyGenerator<KeyTag>
        : key_buffer_storage(typename key_traits<KeyTag>::generator{})
    {
    }

    /// Invoke generate once on the final storage and propagate any exception.
    template <KeyGenerator<KeyTag> G>
    explicit key_buffer_storage(G&& generate)
        : key_buffer_storage(for_overwrite)
    {
        std::forward<G>(generate)(writable_bytes());
    }

    /// @warning All-zero key bytes are publicly known.
    explicit key_buffer_storage(zero_t) noexcept
        : storage_{}
    {
    }

    /// @pre Write all bytes before reading or using the key.
    explicit key_buffer_storage(for_overwrite_t) noexcept {}

    /// Wipes the key bytes before releasing the buffer.
    ~key_buffer_storage() { wipe(storage_); }

    /// Prevent duplication of confidential key material.
    key_buffer_storage(key_buffer_storage const&) = delete;
    /// Prevent duplication of confidential key material.
    key_buffer_storage& operator=(key_buffer_storage const&) = delete;

    /// @pre The owner remains alive while the view is in use.
    key_ref<KeyTag> ref() const& noexcept { return key_ref<KeyTag>{storage_}; }

    /// Borrowing from a temporary owner would allow a dangling key view.
    key_ref<KeyTag> ref() && = delete ("A key view can dangle when borrowed from a temporary owner");
    /// Borrowing from a temporary owner would allow a dangling key view.
    key_ref<KeyTag> ref() const&& = delete ("A key view can dangle when borrowed from a temporary owner");

    /// @return A borrowed view of this key.
    /// @see ref()
    operator key_ref<KeyTag>() const& noexcept { return ref(); }

    /// Borrowing from a temporary owner would allow a dangling key view.
    operator key_ref<KeyTag>() && = delete ("A key view can dangle when borrowed from a temporary owner");
    /// Borrowing from a temporary owner would allow a dangling key view.
    operator key_ref<KeyTag>() const&& = delete ("A key view can dangle when borrowed from a temporary owner");
};

/// @ingroup potassium_keys
/// Move-only guarded key, generated directly in its allocation.
template <class KeyTag>
class secret_key
{
    struct key_bytes
    {
        std::array<std::byte, key_traits<KeyTag>::size> bytes;

        explicit key_bytes(zero_t) noexcept
            : bytes{}
        {
        }

        explicit key_bytes(for_overwrite_t) noexcept {}
    };

    std::indirect<key_bytes, allocator<key_bytes>> storage_;

public:
    /// The tag type of the key.
    using key_tag = KeyTag;

    /// Generate directly in guarded storage using the key purpose's generator.
    secret_key()
        requires detail::HasDefaultKeyGenerator<KeyTag>
        : secret_key(typename key_traits<KeyTag>::generator{})
    {
    }

    /// Invoke generate once on the final storage and propagate any exception.
    template <KeyGenerator<KeyTag> G>
    explicit secret_key(G&& generate)
        : secret_key(for_overwrite)
    {
        std::forward<G>(generate)(writable_bytes());
    }

    /// @warning All-zero key bytes are publicly known.
    explicit secret_key(zero_t tag)
        : storage_(std::in_place, tag)
    {
    }

    /// @pre Write all bytes before reading or using the key.
    explicit secret_key(for_overwrite_t tag)
        : storage_(std::in_place, tag)
    {
    }

    /// Prevent duplication of confidential key material.
    secret_key(secret_key const&) = delete;
    /// Prevent duplication of confidential key material.
    secret_key& operator=(secret_key const&) = delete;

    /// Transfers ownership of the guarded allocation.
    secret_key(secret_key&&) noexcept = default;
    /// Releases the current allocation and takes ownership of the source allocation.
    secret_key& operator=(secret_key&&) noexcept = default;

    /// Writable destination for key generation or derivation.
    /// @pre The owner has a live allocation and retains it while the span is in use.
    std::span<std::byte, key_traits<KeyTag>::size> writable_bytes() & noexcept { return storage_->bytes; }

    /// @pre The owner has a live allocation and retains it while the view is in use.
    key_ref<KeyTag> ref() const& noexcept { return key_ref<KeyTag>{storage_->bytes}; }

    /// Borrowing from a temporary owner would allow a dangling key view.
    key_ref<KeyTag> ref() && = delete ("A key view can dangle when borrowed from a temporary owner");
    /// Borrowing from a temporary owner would allow a dangling key view.
    key_ref<KeyTag> ref() const&& = delete ("A key view can dangle when borrowed from a temporary owner");

    /// @return A borrowed view of this key.
    /// @see ref()
    /// @pre The owner has a live allocation and retains it while the view is in use.
    operator key_ref<KeyTag>() const& noexcept { return ref(); }

    /// Borrowing from a temporary owner would allow a dangling key view.
    operator key_ref<KeyTag>() && = delete ("A key view can dangle when borrowed from a temporary owner");
    /// Borrowing from a temporary owner would allow a dangling key view.
    operator key_ref<KeyTag>() const&& = delete ("A key view can dangle when borrowed from a temporary owner");
};

/// @ingroup potassium_keys
/// Borrowed writable destination for a specific key purpose.
template <class KeyTag>
class key_out
{
public:
    /// Writable view with the exact key size.
    using span_type = std::span<std::byte, key_traits<KeyTag>::size>;

    /// @pre Keep the destination storage alive until the write completes.
    explicit constexpr key_out(span_type bytes) noexcept
        : bytes_(bytes)
    {
    }

    /// Borrow the writable bytes of a guarded key.
    key_out(secret_key<KeyTag>& key) noexcept
        : key_out(key.writable_bytes())
    {
    }

    /// Borrow the writable bytes of an in-place key.
    key_out(key_buffer_storage<KeyTag>& key) noexcept
        : key_out(key.writable_bytes())
    {
    }

    /// Return the borrowed output range.
    constexpr span_type bytes() const noexcept { return bytes_; }

private:
    span_type bytes_;
};

/// @ingroup potassium_keys
/// @brief Generate a guarded key with the key purpose's default generator.
/// @pre A custom default generator reports failure only through std::bad_alloc or crypto_error.
/// @return The generated key, errc::allocation_failed, or errc::crypto_failed.
template <class KeyTag>
    requires detail::HasDefaultKeyGenerator<KeyTag>
std::expected<secret_key<KeyTag>, errc> make_secret_key(std::nothrow_t) noexcept
try
{
    return std::expected<secret_key<KeyTag>, errc>{std::in_place};
}
catch (std::bad_alloc const&)
{
    return std::unexpected(errc::allocation_failed);
}
catch (crypto_error const&)
{
    return std::unexpected(errc::crypto_failed);
}

/// @ingroup potassium_keys
/// @brief Generate a guarded key with the key purpose's default generator.
/// @pre A custom default generator reports failure only through std::bad_alloc or crypto_error.
/// @throws std::bad_alloc If guarded allocation fails or the generator throws std::bad_alloc.
/// @throws crypto_error If the key generator reports a cryptographic failure.
template <class KeyTag>
    requires detail::HasDefaultKeyGenerator<KeyTag>
secret_key<KeyTag> make_secret_key()
{
    auto result = make_secret_key<KeyTag>(std::nothrow);
    if (!result) throw_error(result.error());
    return std::move(*result);
}

/// @ingroup potassium_encryption_types
/// @brief Generate a nonce for an algorithm that permits random nonces.
/// @tparam A Algorithm whose nonce size determines the number of random bytes.
/// @return A freshly generated nonce for A.
template <RandomNonceAlgorithm A>
nonce_buffer<A> generate_nonce() noexcept
{
    std::array<std::byte, algorithm_traits<A>::nonce_size> bytes;
    random_fill(bytes);
    return nonce_buffer<A>{bytes};
}

}  // namespace potassium

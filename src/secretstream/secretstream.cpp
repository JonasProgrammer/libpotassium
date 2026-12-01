// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>

/// @brief Authenticated encryption of ordered records with XChaCha20-Poly1305.
/// @see @ref potassium_secretstream
export module potassium.secretstream;

export import potassium.core;
import std;

/// @defgroup potassium_secretstream Encrypted record streams
/// @brief Encrypt and authenticate an ordered sequence of records.
///
/// Import @c potassium.secretstream to use this API.
///
/// Create a @ref potassium::secretstream::sender "sender" with @ref potassium::secretstream::start_push "start_push" and send its public header before the first encrypted record.
/// Create a @ref potassium::secretstream::receiver "receiver" with @ref potassium::secretstream::start_pull "start_pull", the same key and the header.
/// Keep record boundaries and supply each record's associated data verbatim when opening it.
/// Pass an empty span for records with no associated data.
///
/// The sender marks its last record with @ref potassium::secretstream::record_tag::final "record_tag::final".
/// After processing the stream, check @ref potassium::secretstream::receiver::finished "finished()" to detect a missing final record.
/// Both peers close and wipe their state upon processing a final record.
/// To reuse the allocation, call `std::move(stream).close_for_reuse()` on the sender or receiver and pass the returned handle to a new stream.

/// @brief Stateful authenticated encryption of ordered records.
/// @see @ref potassium_secretstream
export namespace potassium::secretstream
{
/// @addtogroup potassium_secretstream
/// @{

/// @struct potassium::secretstream::key_tag
/// @brief Confidential key purpose for secretstream.
struct key_tag;

/// Length in bytes of the public stream header.
inline constexpr std::size_t header_size = 24;

/// Extra bytes in each encrypted record.
inline constexpr std::size_t record_overhead = 17;

/// Maximum plaintext length for an individual record.
inline constexpr std::size_t messagebytes_max = std::min<std::uintmax_t>(std::numeric_limits<std::size_t>::max() - record_overhead, 64ull * (0xffffffffull - 1));
/// @}
}  // namespace potassium::secretstream

export namespace potassium
{
/// Confidential key traits for secretstream.
template <>
struct key_traits<secretstream::key_tag>
{
    /// Default generator for this key purpose.
    using generator = random_key_generator;

    /// Key length in bytes.
    static constexpr std::size_t size = 32;
};
}  // namespace potassium

namespace potassium::secretstream::detail
{
class stream_state;
}  // namespace potassium::secretstream::detail

export namespace potassium::secretstream
{
/// @addtogroup potassium_secretstream
/// @{

/// Borrowed key for stream initialization.
using stream_key_ref = key_ref<key_tag>;

/// Backend state type for caller-provided storage.
using state_type = crypto_secretstream_xchacha20poly1305_state;

/// Immobile, inline storage that can back a sender or receiver.
class inplace_state
{
public:
    /// Value-initialize the backend state.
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

/// Move-only handle to idle storage for a sender or receiver.
class state_storage
{
public:
    /// Allocate state in guarded memory.
    /// @throws std::bad_alloc If allocation fails.
    state_storage();

    /// Wipe and borrow preallocated state from inline storage or a custom owner.
    /// @pre The state outlives the handle and any stream or handle it is moved into.
    /// @pre The state is reserved for exclusive use by this handle and its successors.
    explicit state_storage(state_type& state) noexcept;

    /// Transfer the storage and empty the source handle.
    state_storage(state_storage&& other) noexcept;
    /// Release the previous storage, transfer the new storage and empty the source handle.
    state_storage& operator=(state_storage&& other) noexcept;

    /// @return Whether this handle holds storage for a new stream.
    [[nodiscard]] explicit operator bool() const noexcept;

private:
    friend class detail::stream_state;
    using guarded_state = std::indirect<state_type, allocator<state_type>>;
    std::variant<std::monostate, guarded_state, std::reference_wrapper<state_type>> storage_;

    state_type& get() noexcept;
};

/// Copyable public header sent ahead of the first encrypted record.
struct stream_header
{
    /// Header bytes in transmission order.
    std::array<std::byte, header_size> storage{};

    /// @return Writable bytes for importing a header from the wire.
    constexpr std::span<std::byte, header_size> bytes() & noexcept { return storage; }

    /// @return Read-only header bytes.
    constexpr std::span<std::byte const, header_size> bytes() const& noexcept { return storage; }

    /// Borrowing requires a live lvalue owner.
    std::span<std::byte const, header_size> bytes() const&& = delete;
};

/// Authenticated type of a stream record.
enum class record_tag : unsigned char
{
    /// An ordinary record.
    message = 0,
    /// The end of an application-defined group of records.
    push = 1,
    /// Rekey both peers after processing this record.
    rekey = 2,
    /// Finish the stream after processing this record.
    final = 3,
};

/// Authenticated plaintext and record tag.
struct pull_result
{
    /// Plaintext in guarded storage.
    secure_buffer plaintext;
    /// Tag authenticated with the record.
    record_tag tag;
};

class sender;
class receiver;

/// @brief Initialize a sender using newly allocated guarded storage and generate its public header.
/// @param key Shared secret key for both ends of the stream.
/// @return The initialized sender, or @c errc::crypto_failed if initialization fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<sender, errc> start_push(stream_key_ref key, std::nothrow_t) noexcept;

/// @brief Initialize a sender using newly allocated guarded storage and generate its public header.
/// @param key Shared secret key for both ends of the stream.
/// @throws crypto_error If initialization fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
sender start_push(stream_key_ref key);

/// @brief Initialize a sender using caller storage and generate its public header.
/// @param key Shared secret key for both ends of the stream.
/// @param storage Idle storage consumed by initialization.
/// @pre The state storage is disjoint from the key.
/// @return The initialized sender, or @c errc::crypto_failed if the storage handle is empty or initialization fails.
std::expected<sender, errc> start_push(stream_key_ref key, state_storage&& storage, std::nothrow_t) noexcept;

/// @brief Initialize a sender using caller storage and generate its public header.
/// @param key Shared secret key for both ends of the stream.
/// @param storage Idle storage consumed by initialization.
/// @pre The state storage is disjoint from the key.
/// @throws crypto_error If the storage handle is empty or initialization fails.
sender start_push(stream_key_ref key, state_storage&& storage);

/// @brief Initialize a receiver with the sender's header in newly allocated guarded storage.
/// @param key Shared secret key for both ends of the stream.
/// @param header The public header received from the sender.
/// @note Record authentication depends on the supplied key and header.
/// @return The initialized receiver, or @c errc::crypto_failed if initialization fails.
/// Allocation failure yields @c errc::allocation_failed.
std::expected<receiver, errc> start_pull(stream_key_ref key, stream_header const& header, std::nothrow_t) noexcept;

/// @brief Initialize a receiver with the sender's header in newly allocated guarded storage.
/// @param key Shared secret key for both ends of the stream.
/// @param header The public header received from the sender.
/// @note Record authentication depends on the supplied key and header.
/// @throws crypto_error If initialization fails.
/// @throws std::bad_alloc If required storage cannot be allocated.
receiver start_pull(stream_key_ref key, stream_header const& header);

/// @brief Initialize a receiver with the sender's header in caller storage.
/// @param key Shared secret key for both ends of the stream.
/// @param header The public header received from the sender.
/// @param storage Idle storage consumed by initialization.
/// @pre The state storage is disjoint from the key and header.
/// @note Record authentication depends on the supplied key and header.
/// @return The initialized receiver, or @c errc::crypto_failed if the storage handle is empty or initialization fails.
std::expected<receiver, errc> start_pull(stream_key_ref key, stream_header const& header, state_storage&& storage, std::nothrow_t) noexcept;

/// @brief Initialize a receiver with the sender's header in caller storage.
/// @param key Shared secret key for both ends of the stream.
/// @param header The public header received from the sender.
/// @param storage Idle storage consumed by initialization.
/// @pre The state storage is disjoint from the key and header.
/// @note Record authentication depends on the supplied key and header.
/// @throws crypto_error If the storage handle is empty or initialization fails.
receiver start_pull(stream_key_ref key, stream_header const& header, state_storage&& storage);
/// @}
}  // namespace potassium::secretstream

/// @cond INTERNAL
namespace potassium::secretstream::detail
{
class stream_state
{
public:
    explicit stream_state(state_storage&& storage) noexcept;
    stream_state(stream_state&& other) noexcept;
    stream_state& operator=(stream_state&& other) noexcept;
    ~stream_state();

    explicit operator bool() const noexcept { return active_; }

    state_type& get() noexcept { return storage_.get(); }

    void close() noexcept;
    state_storage release() noexcept;

private:
    state_storage storage_;
    bool active_ = true;
};
}  // namespace potassium::secretstream::detail

/// @endcond

export namespace potassium::secretstream
{
/// @addtogroup potassium_secretstream
/// @{

/// Move-only state for sealing an ordered stream of records.
class sender
{
public:
    /// Transfer the stream state, leaving the source closed.
    sender(sender&&) noexcept = default;
    /// Wipe the previous state and take the source state.
    sender& operator=(sender&&) noexcept = default;

    /// @return A copy of the public header.
    [[nodiscard]] stream_header header() const noexcept { return header_; }

    /// Close the sender, wipe its state and return storage for a new stream.
    /// Also works after sending a final record.
    /// @return An empty handle if the storage was already moved out.
    [[nodiscard]] state_storage close_for_reuse() && noexcept { return state_.release(); }

    /// @brief Seal a record and return its encrypted bytes.
    /// @param message Bytes to encrypt.
    /// @param ad Associated data to authenticate without encrypting it. Pass an empty span if unused.
    /// @param tag The authenticated record type.
    /// @note A final record or backend error closes the sender and wipes its state.
    /// @return The encrypted record, or @c errc::crypto_failed if the stream is closed, the tag or input lengths are invalid or sealing fails.
    /// Allocation failure yields @c errc::allocation_failed.
    std::expected<std::vector<std::byte>, errc> push(std::span<std::byte const> message, std::span<std::byte const> ad, record_tag tag, std::nothrow_t) noexcept;

    /// @brief Seal a record and return its encrypted bytes.
    /// @param message Bytes to encrypt.
    /// @param ad Associated data to authenticate without encrypting it. Pass an empty span if unused.
    /// @param tag The authenticated record type.
    /// @note A final record or backend error closes the sender and wipes its state.
    /// @throws crypto_error If the stream is closed, the tag or input lengths are invalid or sealing fails.
    /// @throws std::bad_alloc If required storage cannot be allocated.
    std::vector<std::byte> push(std::span<std::byte const> message, std::span<std::byte const> ad, record_tag tag = record_tag::message);

    /// @brief Seal a record into caller storage.
    /// @param message Bytes to encrypt.
    /// @param ad Associated data to authenticate without encrypting it. Pass an empty span if unused.
    /// @param[out] out The encrypted record destination, with exactly `message.size() + record_overhead` bytes.
    /// @param tag The authenticated record type.
    /// @pre The output is disjoint from all inputs.
    /// @note On an active stream, an incorrect destination size leaves the stream ready to retry.
    /// @note A final record or backend error closes the sender and wipes its state.
    /// @return Success, or @c errc::crypto_failed if the stream is closed, the tag or input lengths are invalid, the destination has the wrong size or sealing fails.
    std::expected<void, errc> push_into(std::span<std::byte const> message, std::span<std::byte const> ad, std::span<std::byte> out, record_tag tag, std::nothrow_t) noexcept;

    /// @brief Seal a record into caller storage.
    /// @param message Bytes to encrypt.
    /// @param ad Associated data to authenticate without encrypting it. Pass an empty span if unused.
    /// @param[out] out The encrypted record destination, with exactly `message.size() + record_overhead` bytes.
    /// @param tag The authenticated record type.
    /// @pre The output is disjoint from all inputs.
    /// @note On an active stream, an incorrect destination size leaves the stream ready to retry.
    /// @note A final record or backend error closes the sender and wipes its state.
    /// @throws crypto_error If the stream is closed, the tag or input lengths are invalid, the destination has the wrong size or sealing fails.
    void push_into(std::span<std::byte const> message, std::span<std::byte const> ad, std::span<std::byte> out, record_tag tag = record_tag::message);

    /// @brief Rekey the sender between records.
    /// @pre The receiver rekeys at the same position in the stream.
    /// @return Success, or @c errc::crypto_failed if the stream is closed.
    std::expected<void, errc> rekey(std::nothrow_t) noexcept;

    /// @brief Rekey the sender between records.
    /// @pre The receiver rekeys at the same position in the stream.
    /// @throws crypto_error If the stream is closed.
    void rekey();

private:
    /// @cond INTERNAL
    friend std::expected<sender, errc> start_push(stream_key_ref key, state_storage&& storage, std::nothrow_t) noexcept;
    /// @endcond
    explicit sender(state_storage&& storage) noexcept;
    std::expected<void, errc> push_record(std::span<std::byte const> message, std::span<std::byte const> ad, std::span<std::byte> out, record_tag tag) noexcept;

    detail::stream_state state_;
    stream_header header_;
};

/// Move-only state for opening an ordered stream of records.
class receiver
{
public:
    /// Transfer the stream state and final authentication result, leaving the source closed.
    receiver(receiver&& other) noexcept;
    /// Wipe the previous state and take the source state and final authentication result.
    receiver& operator=(receiver&& other) noexcept;

    /// @brief Check whether the receiver authenticated a final record.
    /// @note Check this after the last received record to detect truncation.
    [[nodiscard]] bool finished() const noexcept { return finished_; }

    /// Close the receiver, wipe its state and return storage for a new stream.
    /// Also works after authenticating a final record or closing on an error.
    /// @return An empty handle if the storage was already moved out.
    [[nodiscard]] state_storage close_for_reuse() && noexcept { return state_.release(); }

    /// @brief Authenticate a record and return its plaintext and tag.
    /// @param record The complete next encrypted record.
    /// @param ad The associated data supplied when sealing this record.
    /// @note A final record closes the receiver and wipes its state.
    /// @note Invalid record or associated-data lengths, authentication failure or an unrecognized tag close the receiver and wipe its state.
    /// @return Guarded plaintext and its authenticated tag, or @c errc::crypto_failed if the stream is closed, the tag or input lengths are invalid or authentication fails.
    /// Allocation failure yields @c errc::allocation_failed.
    std::expected<pull_result, errc> pull(std::span<std::byte const> record, std::span<std::byte const> ad, std::nothrow_t) noexcept;

    /// @brief Authenticate a record and return its plaintext and tag.
    /// @param record The complete next encrypted record.
    /// @param ad The associated data supplied when sealing this record.
    /// @note A final record closes the receiver and wipes its state.
    /// @note Invalid record or associated-data lengths, authentication failure or an unrecognized tag close the receiver and wipe its state.
    /// @return Guarded plaintext and its authenticated tag.
    /// @throws crypto_error If the stream is closed, the tag or input lengths are invalid or authentication fails.
    /// @throws std::bad_alloc If required storage cannot be allocated.
    pull_result pull(std::span<std::byte const> record, std::span<std::byte const> ad);

    /// @brief Authenticate a record, write its plaintext to caller storage and return its tag.
    /// @param record The complete next encrypted record.
    /// @param ad The associated data supplied when sealing this record.
    /// @param[out] out The plaintext destination, with exactly `record.size() - record_overhead` bytes for a valid record length.
    /// @pre The output is disjoint from all inputs.
    /// @note On an active stream with valid input lengths, an incorrect destination size leaves the stream ready to retry.
    /// @note Authentication failure or an unrecognized tag wipes the output.
    /// @note A final record closes the receiver and wipes its state.
    /// @note Invalid record or associated-data lengths, authentication failure or an unrecognized tag close the receiver and wipe its state.
    /// @return The authenticated record tag, or @c errc::crypto_failed if the stream is closed, the tag or input lengths are invalid, the destination has the wrong size or authentication fails.
    std::expected<record_tag, errc> pull_into(std::span<std::byte const> record, std::span<std::byte const> ad, std::span<std::byte> out, std::nothrow_t) noexcept;

    /// @brief Authenticate a record, write its plaintext to caller storage and return its tag.
    /// @param record The complete next encrypted record.
    /// @param ad The associated data supplied when sealing this record.
    /// @param[out] out The plaintext destination, with exactly `record.size() - record_overhead` bytes for a valid record length.
    /// @pre The output is disjoint from all inputs.
    /// @note On an active stream with valid input lengths, an incorrect destination size leaves the stream ready to retry.
    /// @note Authentication failure or an unrecognized tag wipes the output.
    /// @note A final record closes the receiver and wipes its state.
    /// @note Invalid record or associated-data lengths, authentication failure or an unrecognized tag close the receiver and wipe its state.
    /// @return The authenticated record tag.
    /// @throws crypto_error If the stream is closed, the tag or input lengths are invalid, the destination has the wrong size or authentication fails.
    record_tag pull_into(std::span<std::byte const> record, std::span<std::byte const> ad, std::span<std::byte> out);

    /// @brief Rekey the receiver between records.
    /// @pre The sender rekeys at the same position in the stream.
    /// @return Success, or @c errc::crypto_failed if the stream is closed.
    std::expected<void, errc> rekey(std::nothrow_t) noexcept;

    /// @brief Rekey the receiver between records.
    /// @pre The sender rekeys at the same position in the stream.
    /// @throws crypto_error If the stream is closed.
    void rekey();

private:
    /// @cond INTERNAL
    friend std::expected<receiver, errc> start_pull(stream_key_ref key, stream_header const& header, state_storage&& storage, std::nothrow_t) noexcept;
    /// @endcond
    explicit receiver(state_storage&& storage) noexcept;
    std::expected<std::size_t, errc> plaintext_size(std::size_t record_size, std::size_t ad_size) noexcept;
    std::expected<record_tag, errc> pull_record(std::span<std::byte const> record, std::span<std::byte const> ad, std::span<std::byte> out) noexcept;

    detail::stream_state state_;
    bool finished_ = false;
};

/// @}
}  // namespace potassium::secretstream

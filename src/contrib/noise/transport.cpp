// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.contrib.noise:transport;

export import :providers;
import potassium.core;
import std;

namespace potassium::contrib::noise::detail
{
/// @cond INTERNAL
/// Wipe every byte of a state before it is reused or its storage is released.
template <class State>
void wipe_state(State& state) noexcept
{
    static_assert(std::is_trivially_copyable_v<State>);
    wipe(std::as_writable_bytes(std::span{&state, 1}));
}

/// @endcond

/// Exclusive access to either guarded or borrowed state.
template <class State>
class state_storage
{
    static_assert(std::is_trivially_copyable_v<State> && std::is_nothrow_default_constructible_v<State>);

    struct release_state
    {
        bool owns;

        void operator()(State* state) const noexcept
        {
            wipe_state(*state);
            if (owns)
            {
                std::destroy_at(state);
                allocator<State>::deallocate(state, 1);
            }
        }
    };

    std::unique_ptr<State, release_state> state_;

public:
    /// Allocate state in guarded storage.
    /// @throws std::bad_alloc If allocation fails.
    state_storage()
        : state_(std::construct_at(allocator<State>::allocate(1)), release_state{true})
    {
    }

    /// Borrow caller-owned state.
    /// @pre The state remains at a stable address and is reserved for this handle and its successors.
    explicit state_storage(State& state) noexcept
        : state_(&state, release_state{false})
    {
    }

    /// Transfer access to the source storage.
    state_storage(state_storage&&) noexcept = default;

    /// Wipe and release the current storage, then take access to the source storage.
    state_storage& operator=(state_storage&&) noexcept = default;

    /// Whether the handle owns or borrows storage.
    [[nodiscard]] bool has_value() const noexcept { return static_cast<bool>(state_); }

    /// @pre This handle has storage.
    State& get() & noexcept { return *state_; }

    /// @pre This handle has storage.
    State const& get() const& noexcept { return *state_; }

    /// Borrowing requires an lvalue storage handle.
    State const& get() const&& = delete ("A state reference can dangle when borrowed from a temporary handle");

    /// Wipe any stored state while retaining the storage.
    void clear() noexcept
    {
        if (state_) wipe_state(*state_);
    }
};

/// A stable-address, allocation-free state owner.
template <class State>
class inplace_state
{
    State state_{};

public:
    /// Initialize the inline state.
    inplace_state() noexcept = default;

    /// Wipe the state before its storage is released.
    ~inplace_state() { wipe_state(state_); }

    /// In-place state cannot move or be copied.
    inplace_state(inplace_state const&) = delete;
    /// In-place state cannot be replaced.
    inplace_state& operator=(inplace_state const&) = delete;

    /// Borrow storage while this object remains alive.
    State& get() & noexcept { return state_; }
};

/// @cond INTERNAL
template <class P, bool Sending>
class transport_direction;
/// @endcond
}  // namespace potassium::contrib::noise::detail

export namespace potassium::contrib::noise
{
/// @defgroup potassium_noise_transport Ordered transport
/// @ingroup potassium_noise
/// @brief Send and receive authenticated records after the handshake.
/// @details Each direction obtained from the handshake maintains its own record counter.
/// Deliver the records in the order sent, with boundaries provided by your transport.
/// A record includes a 16-byte tag and must fit in 65,535 bytes including that tag.
/// The @ref detail::transport_direction "transport operations" are available through the role's sender or receiver.
/// The direction wipes its key on closure or counter exhaustion.
/// @{

/// Dedicated storage for one keyed Noise transport direction.
template <class P>
class transport_state_type
{
    template <class, bool>
    friend class detail::transport_direction;

    transport_state_type(transport_state_type const&) = default;
    transport_state_type& operator=(transport_state_type const&) = default;

    std::array<std::byte, P::cipher::key_size> key_{};
    std::uint64_t counter_{};
    bool active_{};
    typename P::cipher::scratch_type scratch_{};

public:
    /// Initialize an empty state of a caller-managed transport direction.
    transport_state_type() noexcept = default;
};

/// Exclusive handle for guarded or caller-supplied transport state.
template <class P>
using transport_state_storage = detail::state_storage<transport_state_type<P>>;

/// In-place transport storage at a stable address.
template <class P>
using inplace_transport_state = detail::inplace_state<transport_state_type<P>>;
/// @}
}  // namespace potassium::contrib::noise

namespace potassium::contrib::noise::detail
{
/// @cond INTERNAL
inline constexpr auto reserved_transport_nonce = std::numeric_limits<std::uint64_t>::max();

constexpr bool advance_transport_counter(std::uint64_t& counter) noexcept
{
    if (counter != reserved_transport_nonce) ++counter;
    return counter != reserved_transport_nonce;
}

static_assert(
        []
        {
            auto counter = reserved_transport_nonce - 2;
            return advance_transport_counter(counter) && counter == reserved_transport_nonce - 1 && !advance_transport_counter(counter) && counter == reserved_transport_nonce &&
                   !advance_transport_counter(counter) && counter == reserved_transport_nonce;
        }());

/// @pre The storage has a value and is disjoint from the key.
template <class P, bool Sending>
transport_direction<P, Sending> make_direction(transport_state_storage<P>&& storage, std::span<std::byte const, 32> key) noexcept;

/// @endcond

/// Common interface behind @ref transport_sender and @ref transport_receiver.
template <class P, bool Sending>
class transport_direction
{
    friend transport_direction make_direction<P, Sending>(transport_state_storage<P>&&, std::span<std::byte const, 32>) noexcept;

    static constexpr std::size_t record_size_max = 65535;
    using cipher = typename P::cipher;

    transport_state_storage<P> storage_;

    explicit transport_direction(transport_state_storage<P>&& storage, std::span<std::byte const, 32> key) noexcept
        : storage_(std::move(storage))
    {
        storage_.clear();
        auto& state = storage_.get();
        std::ranges::copy(key, state.key_.begin());
        state.active_ = true;
    }

    void advance() noexcept
    {
        if (!advance_transport_counter(storage_.get().counter_)) storage_.clear();
    }

    static bool valid_lengths(std::size_t ciphertext, std::size_t plaintext) noexcept
    {
        return ciphertext <= record_size_max && ciphertext >= cipher::tag_size && ciphertext - cipher::tag_size == plaintext;
    }

public:
    /// Transfer the direction and its storage without copying the key.
    transport_direction(transport_direction&&) noexcept = default;

    /// Wipe and release the current direction, then take ownership of the source.
    transport_direction& operator=(transport_direction&&) noexcept = default;

    /// Return true if this direction has been closed, exhausted, or moved from.
    [[nodiscard]] bool closed() const noexcept { return !storage_.has_value() || !storage_.get().active_; }

    /// Wipe the direction and return its storage for reuse.
    [[nodiscard]] transport_state_storage<P> close_for_reuse() && noexcept
    {
        storage_.clear();
        return std::move(storage_);
    }

    /// Seal one ordered Noise transport record into the caller's buffer.
    /// @anchor potassium_noise_seal
    /// @param plaintext Application payload for this record.
    /// @param[out] ciphertext Destination of plaintext size plus tag size.
    /// @return `errc::crypto_failed` if the direction is closed, the lengths are invalid, or encryption fails.
    /// @note Invalid lengths leave the direction unchanged. Encryption failure wipes the output and closes the sender.
    /// @pre The output and input are disjoint and the operation has exclusive access to its state.
    std::expected<void, errc> seal_into(std::span<std::byte const> plaintext, std::span<std::byte> ciphertext, std::nothrow_t const&) noexcept
        requires Sending
    {
        if (closed() || !valid_lengths(ciphertext.size(), plaintext.size())) return std::unexpected(errc::crypto_failed);
        auto& state = storage_.get();
        if (!cipher::seal_into(state.scratch_,
                               fixed_bytes<std::byte const, cipher::key_size>{state.key_},
                               std::uint64_t{state.counter_},
                               input_bytes{},
                               input_bytes{plaintext},
                               output_bytes{ciphertext},
                               std::nothrow))
        {
            wipe(ciphertext);
            storage_.clear();
            return std::unexpected(errc::crypto_failed);
        }
        advance();
        return {};
    }

    /// Seal one ordered Noise transport record or throw.
    /// @see @ref potassium_noise_seal "Sealing a transport record"
    void seal_into(std::span<std::byte const> plaintext, std::span<std::byte> ciphertext)
        requires Sending
    {
        auto result = seal_into(plaintext, ciphertext, std::nothrow);
        if (!result) throw_error(result.error());
    }

    /// Open one ordered Noise transport record into the caller's buffer.
    /// @anchor potassium_noise_open
    /// @param ciphertext Complete received record, including its authentication tag.
    /// @param[out] plaintext Destination of record size minus tag size.
    /// @return `errc::crypto_failed` if the direction is closed, the lengths are invalid, or authentication fails.
    /// @pre The output and input are disjoint and the operation has exclusive access to its state.
    /// @note Authentication failure wipes the output and leaves the receive counter unchanged.
    std::expected<void, errc> open_into(std::span<std::byte const> ciphertext, std::span<std::byte> plaintext, std::nothrow_t const&) noexcept
        requires(!Sending)
    {
        if (closed() || !valid_lengths(ciphertext.size(), plaintext.size())) return std::unexpected(errc::crypto_failed);
        auto& state = storage_.get();
        if (!cipher::open_into(state.scratch_,
                               fixed_bytes<std::byte const, cipher::key_size>{state.key_},
                               std::uint64_t{state.counter_},
                               input_bytes{},
                               input_bytes{ciphertext},
                               output_bytes{plaintext},
                               std::nothrow))
        {
            wipe(plaintext);
            wipe_state(state.scratch_);
            return std::unexpected(errc::crypto_failed);
        }
        advance();
        return {};
    }

    /// Open one ordered Noise transport record or throw.
    /// @see @ref potassium_noise_open "Opening a transport record"
    void open_into(std::span<std::byte const> ciphertext, std::span<std::byte> plaintext)
        requires(!Sending)
    {
        auto result = open_into(ciphertext, plaintext, std::nothrow);
        if (!result) throw_error(result.error());
    }
};

/// @cond INTERNAL
template <class P, bool Sending>
transport_direction<P, Sending> make_direction(transport_state_storage<P>&& storage, std::span<std::byte const, 32> key) noexcept
{
    return transport_direction<P, Sending>{std::move(storage), key};
}

/// @endcond
}  // namespace potassium::contrib::noise::detail

export namespace potassium::contrib::noise
{
/// @addtogroup potassium_noise_transport
/// @{

/// Move-only sender for one Noise transport direction.
/// @see @ref detail::transport_direction "Transport operations"
template <class P>
using transport_sender = detail::transport_direction<P, true>;

/// Move-only receiver for one Noise transport direction.
/// @see @ref detail::transport_direction "Transport operations"
template <class P>
using transport_receiver = detail::transport_direction<P, false>;

/// Local transport directions and channel binding for an interactive handshake.
template <class P>
struct transport_pair
{
    /// Local sending direction.
    transport_sender<P> send;
    /// Local receiving direction.
    transport_receiver<P> receive;
    /// Final handshake hash for use as channel binding.
    std::array<std::byte, P::hash::digest_size> handshake_hash;
};

/// Local sender and channel binding for the initiator of a one-way handshake.
template <class P>
struct transport_send_result
{
    /// Local sending direction.
    transport_sender<P> send;
    /// Final handshake hash for use as channel binding.
    std::array<std::byte, P::hash::digest_size> handshake_hash;
};

/// Local receiver and channel binding for the responder of a one-way handshake.
template <class P>
struct transport_receive_result
{
    /// Local receiving direction.
    transport_receiver<P> receive;
    /// Final handshake hash for use as channel binding.
    std::array<std::byte, P::hash::digest_size> handshake_hash;
};

/// @}
}  // namespace potassium::contrib::noise

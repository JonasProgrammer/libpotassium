// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.contrib.noise:handshake;
export import :transport;

import potassium.core;
import std;

/// @brief Experimental Noise handshakes and ordered transport.
namespace potassium::contrib::noise
{
namespace detail
{
/// @cond INTERNAL
template <class P>
using protocol_description = typename P::definition;

template <class P>
inline constexpr auto const& description = protocol_description<P>::description;

using read_bytes = std::span<std::byte const>;
using write_bytes = std::span<std::byte>;

struct absent_key
{
};

template <class P, bool Initiator>
class handshake;
/// @endcond
}  // namespace detail

/// @defgroup potassium_noise_handshake Handshake messages and state
/// @ingroup potassium_noise
/// @brief Set up the local role, exchange messages, and split into transport directions.
/// @details Start the local role with its required key views and the prologue shared by both peers.
/// For each message, use the @ref detail::handshake "handshake operations" to obtain the layout,
/// then read or write one span per public-key field and one final payload span.
/// Supply the payload span even when it is empty.
/// The spans must total at most 65,535 bytes.
/// The application owns message boundaries and buffers.
///
/// Once every message has been processed, call split() for the available transport directions.
/// Use close_for_reuse() to recover wiped handshake storage after completion or abandonment.
/// @{

/// Borrow matching public and private keys for handshake initialization.
/// @pre Both spans remain alive until the startup call returns.
export template <class P>
struct handshake_keypair_ref
{
    /// Encoded public key for this role.
    std::span<std::byte const, P::dh::public_key_size> public_key;
    /// Matching private key for this role.
    std::span<std::byte const, P::dh::private_key_size> private_key;
};

/// Parameter views for one role of a validated handshake pattern.
/// @tparam P Protocol suite.
/// @tparam Initiator True for the initiator and false for the responder.
/// @details Key members unused by this role are empty placeholders.
/// @pre All supplied views remain valid until startup returns.
export template <class P, bool Initiator>
struct handshake_parameters
{
private:
    static constexpr auto requirements = detail::description<P>.roles[Initiator ? 0 : 1];
    using public_key_view = std::span<std::byte const, P::dh::public_key_size>;

public:
    /// Fresh local key pair for an ephemeral pre-message, when required.
    [[no_unique_address]] std::conditional_t<requirements.local_ephemeral, handshake_keypair_ref<P>, detail::absent_key> local_ephemeral;
    /// Local static key pair, when required by the pattern.
    [[no_unique_address]] std::conditional_t<requirements.local_static, handshake_keypair_ref<P>, detail::absent_key> local_static;
    /// Peer ephemeral public key known in advance, when required by a pre-message.
    [[no_unique_address]] std::conditional_t<requirements.remote_ephemeral, public_key_view, detail::absent_key> remote_ephemeral;
    /// Peer static public key known in advance, when required by a pre-message.
    [[no_unique_address]] std::conditional_t<requirements.remote_static, public_key_view, detail::absent_key> remote_static;
    /// Bytes agreed out of band and bound to the transcript by both peers.
    std::span<std::byte const> prologue{};
};

/// Startup parameters for the initiator.
export template <class P>
using initiator_parameters = handshake_parameters<P, true>;

/// Startup parameters for the responder.
export template <class P>
using responder_parameters = handshake_parameters<P, false>;

/// Snapshot of an encoded peer public key.
export template <class P>
struct peer_public_key
{
    /// Encoded key bytes owned by this snapshot.
    std::array<std::byte, P::dh::public_key_size> storage{};

    /// Borrow the public key bytes from this value.
    std::span<std::byte const, P::dh::public_key_size> bytes() const& noexcept { return storage; }

    /// Borrowing requires an lvalue key snapshot.
    std::span<std::byte const, P::dh::public_key_size> bytes() const&& = delete ("A key view can dangle when borrowed from a temporary value");
};

/// Direction of a message from the perspective of the local role.
export enum class message_direction {
    /// Send the next message.
    write,
    /// Receive the next message.
    read,
};

/// Type of public-key wire field, in message token order.
export enum class field_kind {
    /// The sender's ephemeral key.
    ephemeral,
    /// The sender's static key.
    static_key,
};

/// Complete wire extent of one public-key field.
export struct public_key_field
{
    /// Whether this field carries an ephemeral or static key.
    field_kind kind;
    /// Wire length in bytes, including the authentication tag when present.
    std::size_t size;
};

/// Field sizes for the next message, followed by a variable-length payload.
export class message_layout
{
public:
    /// Whether the local role sends or receives this message.
    message_direction direction;
    /// Bytes added to the plaintext payload, zero for a clear payload.
    std::size_t payload_overhead{};

    /// @return Key fields in wire order, with the authentication tag included where present.
    std::span<public_key_field const> public_key_fields() const& noexcept { return {public_keys_.data(), key_count_}; }

    /// Borrowing requires an lvalue layout.
    std::span<public_key_field const> public_key_fields() const&& = delete ("A field view can dangle when borrowed from a temporary layout");

    /// @return Total fields, including the final payload even when it is empty.
    std::size_t field_count() const noexcept { return key_count_ + 1; }

private:
    template <class P, bool Initiator>
    friend class detail::handshake;

    explicit message_layout(message_direction next_direction) noexcept
        : direction(next_direction)
    {
    }

    std::array<public_key_field, 2> public_keys_{};
    std::size_t key_count_{};
};

/// @}

/// @cond INTERNAL
namespace detail
{
template <class P>
struct handshake_working_state
{
    struct keypair
    {
        std::array<std::byte, P::dh::public_key_size> public_key{};
        std::array<std::byte, P::dh::private_key_size> private_key{};
    };

    typename P::dh::scratch_type dh_scratch{};
    typename P::cipher::scratch_type cipher_scratch{};
    typename P::hash::scratch_type hash_scratch{};
    keypair local_ephemeral{};
    keypair local_static{};
    std::array<std::byte, P::dh::public_key_size> remote_ephemeral{};
    std::array<std::byte, P::dh::shared_secret_size> shared_secret{};
    std::array<std::byte, P::hash::digest_size> chaining_key{};
    std::array<std::byte, P::hash::digest_size> next_hash{};
    std::array<std::byte, P::hash::digest_size * 2> key_blocks{};
    std::array<std::byte, P::cipher::key_size> cipher_key{};
    std::uint64_t counter{};
    bool keyed{};
};
}  // namespace detail

/// @endcond

/// @addtogroup potassium_noise_handshake
/// @{

/// Stable-address backing storage for one handshake.
export template <class P>
class handshake_state_type
{
public:
    /// Initialize caller-managed storage for a handshake.
    handshake_state_type() noexcept = default;

private:
    handshake_state_type(handshake_state_type const&) = default;
    handshake_state_type& operator=(handshake_state_type const&) = default;

    template <class Q, bool Initiator>
    friend class detail::handshake;

    detail::handshake_working_state<P> working_{};
    peer_public_key<P> remote_static_{};
    std::array<std::byte, P::hash::digest_size> transcript_{};
    std::array<std::byte, P::cipher::key_size> initiator_to_responder_{};
    [[no_unique_address]] std::conditional_t<detail::description<P>.one_way, detail::absent_key, std::array<std::byte, P::cipher::key_size>> responder_to_initiator_{};
    bool has_remote_static_{};
};

/// Exclusive handle to guarded or caller-provided handshake storage.
export template <class P>
using handshake_state_storage = detail::state_storage<handshake_state_type<P>>;

/// In-place handshake backing storage, wiped on destruction.
export template <class P>
using inplace_handshake_state = detail::inplace_state<handshake_state_type<P>>;

/// @}

namespace detail
{
/// @cond INTERNAL
struct handshake_factory;

/// @endcond

/// @brief Common interface behind @ref initiator_handshake and @ref responder_handshake.
/// @details A successful read or write advances the handshake to the next message.
/// Invalid direction, field lengths, or message size leave the handshake unchanged.
/// A cryptographic processing failure wipes the written output and closes the handshake.
template <class P, bool Initiator>
class handshake
{
    static constexpr auto const& pattern = description<P>;
    static constexpr bool one_way = pattern.one_way;
    static constexpr std::size_t role = Initiator ? 0 : 1;
    static constexpr auto requirements = pattern.roles[role];
    static constexpr auto key_size = P::cipher::key_size;
    static constexpr auto hash_size = P::hash::digest_size;
    static constexpr auto tag_size = P::cipher::tag_size;
    static constexpr std::size_t message_limit = 65'535;

    using state = handshake_state_type<P>;
    using work_state = handshake_working_state<P>;

public:
    /// One-way sender or receiver for the local role, or both directions for an interactive pattern.
    using split_result = std::conditional_t<one_way, std::conditional_t<Initiator, transport_send_result<P>, transport_receive_result<P>>, transport_pair<P>>;

    /// Transfer the current handshake and its state.
    handshake(handshake&&) noexcept = default;
    /// Wipe the current state and take over the source handshake.
    handshake& operator=(handshake&&) noexcept = default;

    /// @return The next message layout, or an empty optional after completion or closure.
    std::optional<message_layout> next_message() const noexcept
    {
        if (!is_open() || next_ == pattern.messages.size()) return std::nullopt;
        auto direction = (next_ % 2 == role) ? message_direction::write : message_direction::read;
        message_layout layout{direction};
        bool keyed = storage_.get().working_.keyed;
        for (auto token : pattern.messages[next_])
        {
            if (token == pattern_token::e)
                layout.public_keys_[layout.key_count_++] = {field_kind::ephemeral, P::dh::public_key_size};
            else if (token == pattern_token::s)
                layout.public_keys_[layout.key_count_++] = {field_kind::static_key, P::dh::public_key_size + (keyed ? tag_size : 0)};
            else
                keyed = true;
        }
        layout.payload_overhead = keyed ? tag_size : 0;
        return layout;
    }

    /// @return The peer's preconfigured or successfully received static public key, if known.
    /// @note Match this key to the intended peer before relying on that identity.
    std::optional<peer_public_key<P>> remote_static() const noexcept
    {
        if (!is_open() || !storage_.get().has_remote_static_) return std::nullopt;
        return storage_.get().remote_static_;
    }

    /// Write one message into the supplied fields or throw.
    /// @see @ref potassium_noise_write_message "Writing a handshake message"
    void write_message_into(read_bytes payload, std::span<write_bytes const> fields)
    {
        if (auto result = write_message_into(payload, fields, std::nothrow); !result) throw_error(result.error());
    }

    /// Write one handshake message into exact wire-field spans.
    /// @anchor potassium_noise_write_message
    /// @param payload Plaintext bytes for the final field.
    /// @param[out] fields Public-key fields in layout order, then a span of payload size plus payload overhead.
    /// @return `errc::crypto_failed` for an invalid layout or processing failure.
    /// @pre Output spans are disjoint from all inputs and from each other.
    std::expected<void, errc> write_message_into(read_bytes payload, std::span<write_bytes const> fields, std::nothrow_t const&) noexcept { return process_message<true>(fields, payload); }

    /// Read one message from the supplied fields or throw.
    /// @see @ref potassium_noise_read_message "Reading a handshake message"
    void read_message_into(std::span<read_bytes const> fields, write_bytes payload)
    {
        if (auto result = read_message_into(fields, payload, std::nothrow); !result) throw_error(result.error());
    }

    /// Read one handshake message from exact wire-field spans.
    /// @anchor potassium_noise_read_message
    /// @param fields Received public-key fields in layout order, then the complete wire payload field.
    /// @param[out] payload Destination of wire payload size minus payload overhead.
    /// @return `errc::crypto_failed` for an invalid layout or processing failure.
    /// @pre The payload output is disjoint from all inputs.
    std::expected<void, errc> read_message_into(std::span<read_bytes const> fields, write_bytes payload, std::nothrow_t const&) noexcept { return process_message<false>(fields, payload); }

    /// Complete the handshake and return transport directions in guarded storage or throw.
    /// @see @ref potassium_noise_split_guarded "Splitting with guarded storage"
    split_result split() &&
    {
        auto result = std::move(*this).split(std::nothrow);
        if (!result) throw_error(result.error());
        return std::move(*result);
    }

    /// Complete the handshake and return transport directions in guarded storage.
    /// @anchor potassium_noise_split_guarded
    /// @return Local transport directions and the final handshake hash.
    /// An incomplete or closed handshake yields `errc::crypto_failed`.
    /// A storage allocation failure yields `errc::allocation_failed`.
    /// @note The handshake closes only on success. Its wiped storage can still be recovered with close_for_reuse().
    std::expected<split_result, errc> split(std::nothrow_t const&) && noexcept
    try
    {
        if (!can_split()) return std::unexpected(errc::crypto_failed);
        transport_state_storage<P> first;
        if constexpr (one_way)
            return std::move(*this).split(std::move(first), std::nothrow);
        else
        {
            transport_state_storage<P> second;
            return std::move(*this).split(std::move(first), std::move(second), std::nothrow);
        }
    }
    catch (std::bad_alloc const&)
    {
        return std::unexpected(errc::allocation_failed);
    }

    /// Complete a one-way handshake using caller-supplied transport storage or throw.
    /// @see @ref potassium_noise_split_one_way "Splitting a one-way handshake"
    split_result split(transport_state_storage<P>&& direction) &&
        requires one_way
    {
        auto result = std::move(*this).split(std::move(direction), std::nothrow);
        if (!result) throw_error(result.error());
        return std::move(*result);
    }

    /// Complete a one-way handshake using caller-supplied transport storage.
    /// @anchor potassium_noise_split_one_way
    /// @param direction Backing state for the initiator's sender or responder's receiver.
    /// @return The local direction and handshake hash, or `errc::crypto_failed` if
    /// the handshake is incomplete or closed, or the handle has no storage.
    /// @note Takes the handle and closes the handshake on success.
    std::expected<split_result, errc> split(transport_state_storage<P>&& direction, std::nothrow_t const&) && noexcept
        requires one_way
    {
        if (!can_split() || !direction.has_value()) return std::unexpected(errc::crypto_failed);
        auto const& current = storage_.get();
        split_result result{make_direction<P, Initiator>(std::move(direction), current.initiator_to_responder_), current.transcript_};
        close();
        return result;
    }

    /// Complete an interactive handshake using caller-supplied transport storage or throw.
    /// @see @ref potassium_noise_split_interactive "Splitting an interactive handshake"
    split_result split(transport_state_storage<P>&& send, transport_state_storage<P>&& receive) &&
        requires(!one_way)
    {
        auto result = std::move(*this).split(std::move(send), std::move(receive), std::nothrow);
        if (!result) throw_error(result.error());
        return std::move(*result);
    }

    /// Complete an interactive handshake using caller-supplied transport storage.
    /// @anchor potassium_noise_split_interactive
    /// @param send Backing state for the local sender.
    /// @param receive Backing state for the local receiver.
    /// @return Both local directions and the handshake hash, or `errc::crypto_failed` if
    /// the handshake is incomplete or closed, either handle has no storage, or the storage aliases.
    /// @note Takes both handles and closes the handshake on success.
    std::expected<split_result, errc> split(transport_state_storage<P>&& send, transport_state_storage<P>&& receive, std::nothrow_t const&) && noexcept
        requires(!one_way)
    {
        if (!can_split() || !send.has_value() || !receive.has_value()) return std::unexpected(errc::crypto_failed);
        if (std::addressof(send.get()) == std::addressof(receive.get())) return std::unexpected(errc::crypto_failed);
        auto const& current = storage_.get();
        auto const& send_key = Initiator ? current.initiator_to_responder_ : current.responder_to_initiator_;
        auto const& receive_key = Initiator ? current.responder_to_initiator_ : current.initiator_to_responder_;
        split_result result{make_direction<P, true>(std::move(send), send_key), make_direction<P, false>(std::move(receive), receive_key), current.transcript_};
        close();
        return result;
    }

    /// Close and wipe this handshake, releasing its storage for reuse.
    [[nodiscard]] handshake_state_storage<P> close_for_reuse() && noexcept
    {
        close();
        return std::move(storage_);
    }

private:
    friend struct handshake_factory;

    explicit handshake(handshake_state_storage<P>&& storage) noexcept
        : storage_(std::move(storage))
    {
    }

    bool is_open() const noexcept { return !closed_ && storage_.has_value(); }

    bool can_split() const noexcept { return is_open() && next_ == pattern.messages.size(); }

    void close() noexcept
    {
        storage_.clear();
        closed_ = true;
    }

    static bool mix_hash(state& current, read_bytes bytes) noexcept
    {
        auto& work = current.working_;
        auto const inputs = std::array<read_bytes, 2>{current.transcript_, bytes};
        if (!P::hash::digest_into(work.hash_scratch, input_spans{inputs}, std::span{work.next_hash}, std::nothrow)) return false;
        current.transcript_ = work.next_hash;
        return true;
    }

    static void copy_keypair(typename work_state::keypair& destination, handshake_keypair_ref<P> source) noexcept
    {
        std::ranges::copy(source.public_key, destination.public_key.begin());
        std::ranges::copy(source.private_key, destination.private_key.begin());
    }

    static bool initialize(state& current, handshake_parameters<P, Initiator> const& parameters) noexcept
    {
        auto& work = current.working_;
        if constexpr (requirements.local_ephemeral) copy_keypair(work.local_ephemeral, parameters.local_ephemeral);
        if constexpr (requirements.local_static) copy_keypair(work.local_static, parameters.local_static);
        if constexpr (requirements.remote_ephemeral) std::ranges::copy(parameters.remote_ephemeral, work.remote_ephemeral.begin());
        if constexpr (requirements.remote_static)
        {
            std::ranges::copy(parameters.remote_static, current.remote_static_.storage.begin());
            current.has_remote_static_ = true;
        }

        auto const name = std::as_bytes(std::span{P::name.data(), P::name.size()});
        if (name.size() <= hash_size)
            std::ranges::copy(name, current.transcript_.begin());
        else
        {
            auto const input = std::array<read_bytes, 1>{name};
            if (!P::hash::digest_into(work.hash_scratch, input_spans{input}, std::span{current.transcript_}, std::nothrow)) return false;
        }
        work.chaining_key = current.transcript_;
        if (!mix_hash(current, parameters.prologue)) return false;
        for (std::size_t owner = 0; owner < pattern.pre_messages.size(); ++owner)
        {
            for (auto token : pattern.pre_messages[owner])
            {
                bool const local = owner == role;
                auto const& key =
                        token == pattern_token::e ? (local ? work.local_ephemeral.public_key : work.remote_ephemeral) : (local ? work.local_static.public_key : current.remote_static_.storage);
                if (!mix_hash(current, key)) return false;
            }
        }
        return true;
    }

    static bool mix_dh(state& current, pattern_token token) noexcept
    {
        auto& work = current.working_;
        bool const initiator_static = token == pattern_token::se || token == pattern_token::ss;
        bool const responder_static = token == pattern_token::es || token == pattern_token::ss;
        auto const& local = (Initiator ? initiator_static : responder_static) ? work.local_static : work.local_ephemeral;
        auto const& peer = (Initiator ? responder_static : initiator_static) ? current.remote_static_.storage : work.remote_ephemeral;
        if (!P::dh::agree_into(work.dh_scratch, std::span{local.private_key}, std::span{peer}, std::span{work.shared_secret}, std::nothrow)) return false;
        auto const derived =
                P::hash::hkdf_into(work.hash_scratch, fixed_bytes<std::byte const, hash_size>{work.chaining_key}, read_bytes{work.shared_secret}, write_bytes{work.key_blocks}, std::nothrow);
        wipe(work.shared_secret);
        if (!derived) return false;
        std::copy_n(work.key_blocks.begin(), hash_size, work.chaining_key.begin());
        std::copy_n(work.key_blocks.begin() + hash_size, key_size, work.cipher_key.begin());
        wipe(work.key_blocks);
        work.counter = 0;
        work.keyed = true;
        return true;
    }

    template <bool Writing>
    using wire_bytes = std::conditional_t<Writing, write_bytes, read_bytes>;

    template <bool Writing>
    using plain_bytes = std::conditional_t<Writing, read_bytes, write_bytes>;

    template <bool Writing>
    static bool process_ephemeral(state& current, wire_bytes<Writing> wire) noexcept
    {
        auto& work = current.working_;
        if constexpr (Writing)
        {
            auto& ephemeral = work.local_ephemeral;
            if (!P::dh::generate_into(work.dh_scratch, std::span{ephemeral.public_key}, std::span{ephemeral.private_key}, std::nothrow)) return false;
            std::ranges::copy(ephemeral.public_key, wire.begin());
        }
        else
            std::ranges::copy(wire, work.remote_ephemeral.begin());
        return mix_hash(current, wire);
    }

    template <bool Writing>
    static bool process_field(state& current, wire_bytes<Writing> wire, plain_bytes<Writing> plain) noexcept
    {
        auto& work = current.working_;
        if (work.keyed)
        {
            if (work.counter == std::numeric_limits<std::uint64_t>::max()) return false;
            if constexpr (Writing)
            {
                if (!P::cipher::seal_into(work.cipher_scratch,
                                          fixed_bytes<std::byte const, key_size>{work.cipher_key},
                                          std::uint64_t{work.counter},
                                          read_bytes{current.transcript_},
                                          read_bytes{plain},
                                          write_bytes{wire},
                                          std::nothrow))
                    return false;
            }
            else
            {
                if (!P::cipher::open_into(work.cipher_scratch,
                                          fixed_bytes<std::byte const, key_size>{work.cipher_key},
                                          std::uint64_t{work.counter},
                                          read_bytes{current.transcript_},
                                          read_bytes{wire},
                                          write_bytes{plain},
                                          std::nothrow))
                    return false;
            }
            ++work.counter;
        }
        else if constexpr (Writing)
            std::ranges::copy(plain, wire.begin());
        else
            std::ranges::copy(wire, plain.begin());
        return mix_hash(current, wire);
    }

    template <bool Writing>
    static bool process_static(state& current, wire_bytes<Writing> wire) noexcept
    {
        if constexpr (Writing)
            return process_field<true>(current, wire, current.working_.local_static.public_key);
        else
        {
            if (!process_field<false>(current, wire, current.remote_static_.storage)) return false;
            current.has_remote_static_ = true;
            return true;
        }
    }

    static bool finish(state& current) noexcept
    {
        auto& work = current.working_;
        if (!P::hash::hkdf_into(work.hash_scratch, fixed_bytes<std::byte const, hash_size>{work.chaining_key}, read_bytes{}, write_bytes{work.key_blocks}, std::nothrow)) return false;
        std::copy_n(work.key_blocks.begin(), key_size, current.initiator_to_responder_.begin());
        if constexpr (!one_way) std::copy_n(work.key_blocks.begin() + hash_size, key_size, current.responder_to_initiator_.begin());
        wipe(std::as_writable_bytes(std::span{&work, 1}));
        return true;
    }

    template <bool Writing>
    bool valid_message(std::span<wire_bytes<Writing> const> fields, std::size_t payload_size) const noexcept
    {
        auto const layout = next_message();
        constexpr auto direction = Writing ? message_direction::write : message_direction::read;
        if (!layout || layout->direction != direction || fields.size() != layout->field_count()) return false;
        auto wire = fields.begin();
        for (auto key : layout->public_key_fields())
        {
            if (wire->size() != key.size) return false;
            ++wire;
        }
        if (wire->size() < layout->payload_overhead || wire->size() - layout->payload_overhead != payload_size) return false;
        std::size_t remaining = message_limit;
        for (auto field : fields)
        {
            if (field.size() > remaining) return false;
            remaining -= field.size();
        }
        return true;
    }

    template <bool Writing>
    bool process_fields(state& current, std::span<wire_bytes<Writing> const> fields, plain_bytes<Writing> payload) noexcept
    {
        auto wire = fields.begin();
        for (auto token : pattern.messages[next_])
        {
            switch (token)
            {
            case pattern_token::e:
                if (!process_ephemeral<Writing>(current, *wire++)) return false;
                break;
            case pattern_token::s:
                if (!process_static<Writing>(current, *wire++)) return false;
                break;
            default:
                if (!mix_dh(current, token)) return false;
                break;
            }
        }
        if (!process_field<Writing>(current, *wire, payload)) return false;
        return next_ + 1 != pattern.messages.size() || finish(current);
    }

    template <bool Writing>
    std::expected<void, errc> process_message(std::span<wire_bytes<Writing> const> fields, plain_bytes<Writing> payload) noexcept
    {
        if (!valid_message<Writing>(fields, payload.size())) return std::unexpected(errc::crypto_failed);
        if (!process_fields<Writing>(storage_.get(), fields, payload))
        {
            if constexpr (Writing)
                for (auto field : fields) wipe(field);
            else
                wipe(payload);
            close();
            return std::unexpected(errc::crypto_failed);
        }
        ++next_;
        return {};
    }

    handshake_state_storage<P> storage_;
    std::size_t next_{};
    bool closed_{};
};

/// @cond INTERNAL
struct handshake_factory
{
    template <class P, bool Initiator>
    static std::expected<handshake<P, Initiator>, errc> start(handshake_parameters<P, Initiator> const& parameters, handshake_state_storage<P>&& storage) noexcept
    {
        if (!storage.has_value()) return std::unexpected(errc::crypto_failed);
        storage.clear();
        if (!handshake<P, Initiator>::initialize(storage.get(), parameters))
        {
            storage.clear();
            return std::unexpected(errc::crypto_failed);
        }
        return handshake<P, Initiator>{std::move(storage)};
    }

    template <class P, bool Initiator>
    static std::expected<handshake<P, Initiator>, errc> start(handshake_parameters<P, Initiator> const& parameters) noexcept
    try
    {
        return start(parameters, handshake_state_storage<P>{});
    }
    catch (std::bad_alloc const&)
    {
        return std::unexpected(errc::allocation_failed);
    }
};

/// @endcond
}  // namespace detail

/// @addtogroup potassium_noise_handshake
/// @{

/// Stateful initiating role of a Noise handshake.
/// @see @ref detail::handshake "Handshake operations"
export template <class P>
using initiator_handshake = detail::handshake<P, true>;

/// Stateful responding role of a Noise handshake.
/// @see @ref detail::handshake "Handshake operations"
export template <class P>
using responder_handshake = detail::handshake<P, false>;

/// Initialize an initiator in supplied storage.
/// @anchor potassium_noise_start_initiator_supplied
/// @param parameters Keys required by this role and the shared prologue.
/// @param storage Backing state, transferred only on success.
/// @pre The storage is disjoint from the supplied parameter views.
/// @return A handshake or `errc::crypto_failed` if the handle is empty or initialization fails.
export template <class P>
std::expected<initiator_handshake<P>, errc> start_initiator(initiator_parameters<P> const& parameters, handshake_state_storage<P>&& storage, std::nothrow_t const&) noexcept
{
    return detail::handshake_factory::start(parameters, std::move(storage));
}

/// Initialize an initiator in supplied storage or throw.
/// @see @ref potassium_noise_start_initiator_supplied "Supplied storage startup"
export template <class P>
initiator_handshake<P> start_initiator(initiator_parameters<P> const& parameters, handshake_state_storage<P>&& storage)
{
    auto result = start_initiator(parameters, std::move(storage), std::nothrow);
    if (!result) throw_error(result.error());
    return std::move(*result);
}

/// Initialize an initiator in guarded storage.
/// @anchor potassium_noise_start_initiator_guarded
/// @param parameters Keys required by this role and the shared prologue.
/// @return A handshake, `errc::allocation_failed` on allocation failure, or `errc::crypto_failed` on initialization failure.
export template <class P>
std::expected<initiator_handshake<P>, errc> start_initiator(initiator_parameters<P> const& parameters, std::nothrow_t const&) noexcept
{
    return detail::handshake_factory::start(parameters);
}

/// Initialize an initiator in guarded storage or throw.
/// @see @ref potassium_noise_start_initiator_guarded "Guarded storage startup"
export template <class P>
initiator_handshake<P> start_initiator(initiator_parameters<P> const& parameters)
{
    auto result = start_initiator(parameters, std::nothrow);
    if (!result) throw_error(result.error());
    return std::move(*result);
}

/// Initialize a responder in supplied storage.
/// @anchor potassium_noise_start_responder_supplied
/// @param parameters Keys required by this role and the shared prologue.
/// @param storage Backing state, transferred only on success.
/// @pre The storage is disjoint from the supplied parameter views.
/// @return A handshake or `errc::crypto_failed` if the handle is empty or initialization fails.
export template <class P>
std::expected<responder_handshake<P>, errc> start_responder(responder_parameters<P> const& parameters, handshake_state_storage<P>&& storage, std::nothrow_t const&) noexcept
{
    return detail::handshake_factory::start(parameters, std::move(storage));
}

/// Initialize a responder in supplied storage or throw.
/// @see @ref potassium_noise_start_responder_supplied "Supplied storage startup"
export template <class P>
responder_handshake<P> start_responder(responder_parameters<P> const& parameters, handshake_state_storage<P>&& storage)
{
    auto result = start_responder(parameters, std::move(storage), std::nothrow);
    if (!result) throw_error(result.error());
    return std::move(*result);
}

/// Initialize a responder in guarded storage.
/// @anchor potassium_noise_start_responder_guarded
/// @param parameters Keys required by this role and the shared prologue.
/// @return A handshake, `errc::allocation_failed` on allocation failure, or `errc::crypto_failed` on initialization failure.
export template <class P>
std::expected<responder_handshake<P>, errc> start_responder(responder_parameters<P> const& parameters, std::nothrow_t const&) noexcept
{
    return detail::handshake_factory::start(parameters);
}

/// Initialize a responder in guarded storage or throw.
/// @see @ref potassium_noise_start_responder_guarded "Guarded storage startup"
export template <class P>
responder_handshake<P> start_responder(responder_parameters<P> const& parameters)
{
    auto result = start_responder(parameters, std::nothrow);
    if (!result) throw_error(result.error());
    return std::move(*result);
}

/// @}
}  // namespace potassium::contrib::noise

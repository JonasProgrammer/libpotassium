// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

#include <catch2/catch_template_test_macros.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

import potassium.aead;
import potassium.contrib.noise;
import potassium.dh;
import potassium.hash;
import potassium.tests.noise_vectors;
import std;

namespace
{
namespace noise = potassium::contrib::noise;
namespace dh = potassium::dh;

using read_bytes = std::span<std::byte const>;
using write_bytes = std::span<std::byte>;
using key_bytes = std::array<std::byte, 32>;
using potassium::errc;

constexpr unsigned hex_digit(char ch)
{
    return ch <= '9' ? static_cast<unsigned>(ch - '0') : static_cast<unsigned>(ch - 'a' + 10);
}

constexpr void decode_into(std::string_view hex, write_bytes output)
{
    for (std::size_t i = 0; i < output.size(); ++i) output[i] = static_cast<std::byte>((hex_digit(hex[2 * i]) << 4) | hex_digit(hex[2 * i + 1]));
}

constexpr key_bytes decode_key(std::string_view hex)
{
    key_bytes result;
    decode_into(hex, result);
    return result;
}

std::vector<std::byte> decode(std::string_view hex)
{
    std::vector<std::byte> result(hex.size() / 2);
    decode_into(hex, result);
    return result;
}

template <typename Definition>
struct test_pattern;

template <bool Initiator>
struct fixture_dh_tag;

template <bool Initiator>
struct fixture_dh : noise::dh_traits<dh::x25519>
{
    static std::expected<void, errc> generate_into(scratch_type&, std::span<std::byte, 32> public_out, std::span<std::byte, 32> private_out, std::nothrow_t const&) noexcept
    {
        constexpr auto key = decode_key(Initiator ? noise_vectors::initiator_ephemeral_key : noise_vectors::responder_ephemeral_key);
        std::ranges::copy(key, private_out.begin());
        return dh::public_key_into(potassium::key_ref<dh::private_key_tag>{private_out}, public_out, std::nothrow);
    }
};
}  // namespace

template <typename Definition>
struct noise::pattern_traits<test_pattern<Definition>>
{
    using definition = Definition;
};

template <bool Initiator>
struct noise::dh_traits<fixture_dh_tag<Initiator>> : fixture_dh<Initiator>
{
};

namespace
{
using noise::e, noise::s, noise::ee, noise::es, noise::se, noise::ss;
using noise::message, noise::pattern_definition, noise::pre_message, noise::valid_pattern;

using custom_nn = test_pattern<pattern_definition<"APPNN", pre_message<>, pre_message<>, message<e>, message<e, ee>>>;
using custom_pre_messages = test_pattern<pattern_definition<"APP2", pre_message<e, s>, pre_message<e, s>, message<ee, es, ss>, message<se>>>;
using mismatched_name = test_pattern<pattern_definition<"XX", pre_message<>, pre_message<>, message<e>, message<e, ee>>>;
using reserved_name = test_pattern<pattern_definition<"XX1", pre_message<>, pre_message<>, message<e>, message<e, ee>>>;
using invalid_name = test_pattern<pattern_definition<"Invalid", pre_message<>, pre_message<>, message<e>, message<e, ee>>>;
using invalid_pre_order = test_pattern<pattern_definition<"APP3", pre_message<s, e>, pre_message<e>, message<ee>>>;
using invalid_pre_token = test_pattern<pattern_definition<"APP3", pre_message<ee>, pre_message<e>, message<e, ee>>>;
using invalid_message_token = test_pattern<pattern_definition<"APP3", pre_message<>, pre_message<>, message<e, int>, message<e, ee>>>;
using unavailable_dh_key = test_pattern<pattern_definition<"APP3", pre_message<>, pre_message<>, message<ee>, message<e>>>;
using repeated_public_key = test_pattern<pattern_definition<"APP3", pre_message<e>, pre_message<>, message<e>, message<e, ee>>>;
using repeated_dh = test_pattern<pattern_definition<"APP3", pre_message<>, pre_message<>, message<e>, message<e, ee, ee>>>;
using missing_messages = test_pattern<pattern_definition<"APP3", pre_message<>, pre_message<>>>;
using missing_dh = test_pattern<pattern_definition<"APP3", pre_message<>, pre_message<>, message<e>, message<e>>>;
using unsafe_initiator_message = test_pattern<pattern_definition<"APP3", pre_message<s>, pre_message<e>, message<e, se>>>;
using unsafe_responder_message = test_pattern<pattern_definition<"APP3", pre_message<>, pre_message<s>, message<e>, message<e, es>>>;
using unsafe_initiator_transport = test_pattern<pattern_definition<"APP3", pre_message<s>, pre_message<>, message<e>, message<e, se>>>;
using unsafe_responder_transport = test_pattern<pattern_definition<"APP3", pre_message<>, pre_message<s>, message<e>, message<e>, message<es>>>;

static_assert(valid_pattern<custom_nn>);
static_assert(valid_pattern<custom_pre_messages>);
static_assert(!valid_pattern<mismatched_name>);
static_assert(!valid_pattern<reserved_name>);
static_assert(!valid_pattern<invalid_name>);
static_assert(!valid_pattern<invalid_pre_order>);
static_assert(!valid_pattern<invalid_pre_token>);
static_assert(!valid_pattern<invalid_message_token>);
static_assert(!valid_pattern<unavailable_dh_key>);
static_assert(!valid_pattern<repeated_public_key>);
static_assert(!valid_pattern<repeated_dh>);
static_assert(!valid_pattern<missing_messages>);
static_assert(!valid_pattern<missing_dh>);
static_assert(!valid_pattern<unsafe_initiator_message>);
static_assert(!valid_pattern<unsafe_responder_message>);
static_assert(!valid_pattern<unsafe_initiator_transport>);
static_assert(!valid_pattern<unsafe_responder_transport>);
static_assert(!valid_pattern<void>);

template <class Split>
concept has_sender = requires(Split value) { value.send; };

template <class Split>
concept has_receiver = requires(Split value) { value.receive; };

using one_way_protocol = noise::protocol<noise::n>;
using one_way_initiator = decltype(std::declval<noise::initiator_handshake<one_way_protocol>&&>().split());
using one_way_responder = decltype(std::declval<noise::responder_handshake<one_way_protocol>&&>().split());
static_assert(has_sender<one_way_initiator> && !has_receiver<one_way_initiator>);
static_assert(!has_sender<one_way_responder> && has_receiver<one_way_responder>);

struct keypair
{
    key_bytes public_key;
    key_bytes private_key;
};

keypair make_keypair(std::string_view secret)
{
    keypair result{{}, decode_key(secret)};
    dh::public_key_into(potassium::key_ref<dh::private_key_tag>{result.private_key}, result.public_key);
    return result;
}

struct role_keys
{
    keypair ephemeral;
    keypair static_key;
};

std::array<role_keys, 2> fixture_keys()
{
    return {{{make_keypair(noise_vectors::initiator_ephemeral_key), make_keypair(noise_vectors::initiator_static_key)},
             {make_keypair(noise_vectors::responder_ephemeral_key), make_keypair(noise_vectors::responder_static_key)}}};
}

template <class P, bool Initiator>
auto parameters(std::array<role_keys, 2> const& keys, read_bytes prologue = {})
{
    constexpr auto role = Initiator ? 0 : 1;
    constexpr auto requirements = P::definition::description.roles[role];
    return noise::handshake_parameters<P, Initiator>{
            .local_ephemeral =
                    [&]
            {
                if constexpr (requirements.local_ephemeral)
                    return noise::handshake_keypair_ref<P>{keys[role].ephemeral.public_key, keys[role].ephemeral.private_key};
                else
                    return decltype(noise::handshake_parameters<P, Initiator>::local_ephemeral){};
            }(),
            .local_static =
                    [&]
            {
                if constexpr (requirements.local_static)
                    return noise::handshake_keypair_ref<P>{keys[role].static_key.public_key, keys[role].static_key.private_key};
                else
                    return decltype(noise::handshake_parameters<P, Initiator>::local_static){};
            }(),
            .remote_ephemeral =
                    [&]
            {
                if constexpr (requirements.remote_ephemeral)
                    return std::span<std::byte const, 32>{keys[1 - role].ephemeral.public_key};
                else
                    return decltype(noise::handshake_parameters<P, Initiator>::remote_ephemeral){};
            }(),
            .remote_static =
                    [&]
            {
                if constexpr (requirements.remote_static)
                    return std::span<std::byte const, 32>{keys[1 - role].static_key.public_key};
                else
                    return decltype(noise::handshake_parameters<P, Initiator>::remote_static){};
            }(),
            .prologue = prologue,
    };
}

// Back one Noise message with a single caller allocation and expose its exact field spans.
class wire_message
{
    static std::size_t size(noise::message_layout const& layout, std::size_t payload_size)
    {
        auto total = payload_size + layout.payload_overhead;
        for (auto field : layout.public_key_fields()) total += field.size;
        return total;
    }

    std::array<write_bytes, 3> writing_{};
    std::array<read_bytes, 3> reading_{};
    std::size_t count_;

public:
    std::vector<std::byte> bytes;

    wire_message(noise::message_layout const& layout, std::size_t payload_size)
        : count_(layout.field_count())
        , bytes(size(layout, payload_size), std::byte{0xcc})
    {
        auto remaining = write_bytes{bytes};
        std::size_t index = 0;
        for (auto field : layout.public_key_fields())
        {
            reading_[index] = writing_[index] = remaining.first(field.size);
            remaining = remaining.subspan(field.size);
            ++index;
        }
        reading_[index] = writing_[index] = remaining;
    }

    auto writing() const { return std::span{writing_}.first(count_); }

    auto reading() const { return std::span{reading_}.first(count_); }
};

template <class Writer, class Reader>
void exchange_message(Writer& writer, Reader& reader, read_bytes payload, std::optional<read_bytes> expected_wire = std::nullopt)
{
    auto const outgoing = writer.next_message();
    auto const incoming = reader.next_message();
    REQUIRE(outgoing.has_value());
    REQUIRE(incoming.has_value());
    CHECK(outgoing->direction == noise::message_direction::write);
    CHECK(incoming->direction == noise::message_direction::read);
    CHECK(outgoing->field_count() == incoming->field_count());
    CHECK(outgoing->payload_overhead == incoming->payload_overhead);

    wire_message wire{*outgoing, payload.size()};
    writer.write_message_into(payload, wire.writing());
    if (expected_wire)
    {
        REQUIRE(wire.bytes.size() == expected_wire->size());
        CHECK(std::ranges::equal(wire.bytes, *expected_wire));
        std::ranges::copy(*expected_wire, wire.bytes.begin());
    }
    std::vector<std::byte> output(payload.size(), std::byte{0xcc});
    reader.read_message_into(wire.reading(), output);
    CHECK(std::ranges::equal(output, payload));
}

template <class Sender, class Receiver>
void exchange_transport(Sender& sender, Receiver& receiver, read_bytes payload, read_bytes expected_wire)
{
    std::vector<std::byte> wire(payload.size() + 16);
    sender.seal_into(payload, wire);
    CHECK(std::ranges::equal(wire, expected_wire));
    std::vector<std::byte> output(payload.size(), std::byte{0xcc});
    receiver.open_into(expected_wire, output);
    CHECK(std::ranges::equal(output, payload));
}

template <class Pattern, class Hash = potassium::hash::sha256>
void check_cacophony_vector()
{
    using I = noise::protocol<Pattern, fixture_dh_tag<true>, potassium::aead::chacha20poly1305_ietf, Hash>;
    using R = noise::protocol<Pattern, fixture_dh_tag<false>, potassium::aead::chacha20poly1305_ietf, Hash>;
    static_assert(I::name == R::name);
    CAPTURE(I::name);
    auto fixture = std::ranges::find(noise_vectors::vectors, I::name, &noise_vectors::test_vector::name);
    REQUIRE(fixture != noise_vectors::vectors.end());

    auto const keys = fixture_keys();
    auto const prologue = decode(noise_vectors::prologue);
    auto a = noise::start_initiator<I>(parameters<I, true>(keys, prologue));
    auto b = noise::start_responder<R>(parameters<R, false>(keys, prologue));
    constexpr auto message_count = I::definition::description.messages.size();
    for (std::size_t index = 0; index < message_count; ++index)
    {
        CAPTURE(index);
        auto const payload = decode(noise_vectors::payloads[index]);
        auto const wire = decode(fixture->ciphertext[index]);
        if (index % 2 == 0)
            exchange_message(a, b, payload, wire);
        else
            exchange_message(b, a, payload, wire);
    }

    CHECK_FALSE(a.next_message());
    CHECK_FALSE(b.next_message());
    auto check_peer = [](auto const& handshake, bool has_static, auto const& expected)
    {
        auto const actual = handshake.remote_static();
        CHECK(actual.has_value() == has_static);
        if (actual) CHECK(actual->storage == expected);
    };
    check_peer(a, I::definition::description.roles[1].local_static, keys[1].static_key.public_key);
    check_peer(b, I::definition::description.roles[0].local_static, keys[0].static_key.public_key);

    auto a_transport = std::move(a).split();
    auto b_transport = std::move(b).split();
    auto const expected_hash = decode(fixture->handshake_hash);
    CHECK(std::ranges::equal(a_transport.handshake_hash, expected_hash));
    CHECK(std::ranges::equal(b_transport.handshake_hash, expected_hash));
    CHECK(std::move(a).split(std::nothrow) == std::unexpected(errc::crypto_failed));
    CHECK(std::move(b).split(std::nothrow) == std::unexpected(errc::crypto_failed));

    for (std::size_t index = message_count; index < fixture->ciphertext.size(); ++index)
    {
        CAPTURE(index);
        auto const payload = decode(noise_vectors::payloads[index]);
        auto const wire = decode(fixture->ciphertext[index]);
        if constexpr (I::definition::description.one_way)
            exchange_transport(a_transport.send, b_transport.receive, payload, wire);
        else if (index % 2 == 0)
            exchange_transport(a_transport.send, b_transport.receive, payload, wire);
        else
            exchange_transport(b_transport.send, a_transport.receive, payload, wire);
    }
}

template <class State>
bool wiped(State const& state)
{
    return std::ranges::all_of(std::as_bytes(std::span{&state, 1}), [](std::byte value) { return value == std::byte{}; });
}
}  // namespace

TEMPLATE_TEST_CASE("Noise SHA256 matches Cacophony",
                   "[noise][interop]",
                   noise::n,
                   noise::k,
                   noise::x,
                   noise::nn,
                   noise::nk,
                   noise::nx,
                   noise::kn,
                   noise::kk,
                   noise::kx,
                   noise::xn,
                   noise::xk,
                   noise::xx,
                   noise::in,
                   noise::ik,
                   noise::ix)
{
    check_cacophony_vector<TestType>();
}

TEST_CASE("Noise SHA512 matches Cacophony", "[noise][interop]")
{
    check_cacophony_vector<noise::xx, potassium::hash::sha512>();
}

TEST_CASE("Noise custom tags bind their wire name and support both pre-message keys", "[noise][patterns]")
{
    auto const keys = fixture_keys();
    auto const prologue = decode(noise_vectors::prologue);
    auto const first = decode(noise_vectors::payloads[0]);
    auto const second = decode(noise_vectors::payloads[1]);

    SECTION("A different name changes the transcript with the same tokens and keys")
    {
        using I = noise::protocol<custom_nn, fixture_dh_tag<true>>;
        using R = noise::protocol<custom_nn, fixture_dh_tag<false>>;
        static_assert(I::name == "Noise_APPNN_25519_ChaChaPoly_SHA256");
        auto a = noise::start_initiator<I>(parameters<I, true>(keys, prologue));
        auto b = noise::start_responder<R>(parameters<R, false>(keys, prologue));
        auto builtin = std::ranges::find(noise_vectors::vectors, noise::protocol<noise::nn>::name, &noise_vectors::test_vector::name);
        REQUIRE(builtin != noise_vectors::vectors.end());
        auto const same_first_wire = decode(builtin->ciphertext[0]);
        exchange_message(a, b, first, same_first_wire);
        exchange_message(b, a, second);
        auto const a_transport = std::move(a).split();
        auto const b_transport = std::move(b).split();
        CHECK(a_transport.handshake_hash == b_transport.handshake_hash);
        CHECK_FALSE(std::ranges::equal(a_transport.handshake_hash, decode(builtin->handshake_hash)));
    }

    SECTION("Pre-shared ephemeral and static key pairs need only payload fields")
    {
        using P = noise::protocol<custom_pre_messages>;
        auto a = noise::start_initiator<P>(parameters<P, true>(keys, prologue));
        auto b = noise::start_responder<P>(parameters<P, false>(keys, prologue));
        REQUIRE(a.next_message());
        CHECK(a.next_message()->field_count() == 1);
        CHECK(a.next_message()->payload_overhead == 16);
        exchange_message(a, b, first);
        exchange_message(b, a, second);
        CHECK(std::move(a).split().handshake_hash == std::move(b).split().handshake_hash);
    }
}

TEST_CASE("Noise handshake preflight preserves state and enforces the full message limit", "[noise][failures]")
{
    using P = noise::protocol<noise::nn>;
    auto a = noise::start_initiator<P>({});
    auto b = noise::start_responder<P>({});
    CHECK(std::move(a).split(std::nothrow) == std::unexpected(errc::crypto_failed));
    REQUIRE(a.next_message());
    CHECK(a.next_message()->direction == noise::message_direction::write);
    CHECK(a.next_message()->payload_overhead == 0);

    constexpr std::size_t maximum_payload_size = 65'535 - 32;
    alignas(256) std::array<std::byte, maximum_payload_size + 2> backing;
    for (std::size_t i = 0; i < backing.size(); ++i) backing[i] = static_cast<std::byte>(i % 251);
    auto const offset = GENERATE(std::size_t{0}, std::size_t{1});
    auto const valid_size = GENERATE(std::size_t{257}, std::size_t{maximum_payload_size});
    CAPTURE(offset, valid_size);
    auto const oversized_payload = read_bytes{backing}.subspan(offset, maximum_payload_size + 1);
    wire_message oversized{*a.next_message(), oversized_payload.size()};
    auto unchanged = [&]
    {
        return std::ranges::all_of(oversized.bytes, [](std::byte value) { return value == std::byte{0xcc}; });
    };
    CHECK(a.write_message_into(oversized_payload, oversized.writing(), std::nothrow) == std::unexpected(errc::crypto_failed));
    CHECK(unchanged());
    CHECK_THROWS_AS(b.write_message_into(oversized_payload, oversized.writing()), potassium::crypto_error);
    CHECK(unchanged());

    auto const payload = oversized_payload.first(valid_size);
    wire_message wire{*a.next_message(), payload.size()};
    CHECK(a.write_message_into(payload, wire.writing().first(1), std::nothrow) == std::unexpected(errc::crypto_failed));
    REQUIRE(a.write_message_into(payload, wire.writing(), std::nothrow));
    CHECK(wire.bytes.size() == 32 + valid_size);
    CHECK(std::ranges::equal(wire.reading().back(), payload));

    std::vector<std::byte> received(payload.size(), std::byte{0xcc});
    CHECK(b.read_message_into(wire.reading().first(1), received, std::nothrow) == std::unexpected(errc::crypto_failed));
    CHECK(std::ranges::all_of(received, [](std::byte value) { return value == std::byte{0xcc}; }));
    REQUIRE(b.read_message_into(wire.reading(), received, std::nothrow));
    CHECK(std::ranges::equal(received, payload));
    exchange_message(b, a, {});
    CHECK(std::move(a).split().handshake_hash == std::move(b).split().handshake_hash);
}

TEST_CASE("Noise terminal handshake errors wipe borrowed state and do not publish peer keys", "[noise][failures]")
{
    using P = noise::protocol<noise::xx>;
    auto const keys = fixture_keys();
    auto const different_prologue = decode(noise_vectors::prologue);
    auto const payload = decode(noise_vectors::payloads[1]);
    noise::handshake_state_type<P> state;
    auto a = noise::start_initiator<P>(parameters<P, true>(keys), noise::handshake_state_storage<P>{state});

    auto const changed_prologue = GENERATE(false, true);
    auto b = noise::start_responder<P>(parameters<P, false>(keys, changed_prologue ? read_bytes{different_prologue} : read_bytes{}));
    exchange_message(a, b, {});
    REQUIRE(b.next_message());
    wire_message wire{*b.next_message(), payload.size()};
    REQUIRE(wire.writing().size() == 3);
    b.write_message_into(payload, wire.writing());

    if (!changed_prologue)
    {
        auto const damaged_field = GENERATE(0, 1, 2);
        auto field = wire.writing()[damaged_field];
        if (damaged_field == 0)
            std::ranges::fill(field, std::byte{});
        else
            field.back() ^= std::byte{1};
    }

    CHECK_FALSE(a.remote_static());
    std::vector<std::byte> received(payload.size(), std::byte{0xcc});
    CHECK(a.read_message_into(wire.reading(), received, std::nothrow) == std::unexpected(errc::crypto_failed));
    CHECK(std::ranges::all_of(received, [](std::byte value) { return value == std::byte{}; }));
    CHECK_FALSE(a.remote_static());
    CHECK_FALSE(a.next_message());
    CHECK(wiped(state));

    auto reusable = std::move(a).close_for_reuse();
    REQUIRE(reusable.has_value());
    CHECK(&reusable.get() == &state);
    a = noise::start_initiator<P>(parameters<P, true>(keys), std::move(reusable));
    CHECK(a.next_message());
    auto recovered = std::move(a).close_for_reuse();
    CHECK(&recovered.get() == &state);
    CHECK(wiped(state));
}

TEST_CASE("Noise wipes replaced and released storage and can retry a rejected split", "[noise][storage]")
{
    using P = noise::protocol<noise::nn>;
    noise::handshake_state_type<P> replaced;
    noise::inplace_handshake_state<P> inline_state;
    noise::inplace_transport_state<P> send_storage;
    noise::transport_state_type<P> receive_storage;

    auto a = noise::start_initiator<P>({}, noise::handshake_state_storage<P>{replaced});
    CHECK_FALSE(wiped(replaced));
    a = noise::start_initiator<P>({}, noise::handshake_state_storage<P>{inline_state.get()});
    CHECK(wiped(replaced));
    auto b = noise::start_responder<P>({});
    exchange_message(a, b, {});
    exchange_message(b, a, {});

    noise::transport_state_storage<P> send{send_storage.get()};
    CHECK(std::move(a).split(std::move(send), std::move(send), std::nothrow) == std::unexpected(errc::crypto_failed));
    CHECK(send.has_value());
    {
        auto a_transport = std::move(a).split(std::move(send), noise::transport_state_storage<P>{receive_storage});
        auto b_transport = std::move(b).split();
        CHECK(wiped(inline_state.get()));
        CHECK(a_transport.handshake_hash == b_transport.handshake_hash);
        CHECK_FALSE(wiped(receive_storage));
        CHECK_FALSE(wiped(send_storage.get()));
        auto reused = std::move(a_transport.send).close_for_reuse();
        CHECK(a_transport.send.closed());
        CHECK(&reused.get() == &send_storage.get());
        CHECK(wiped(send_storage.get()));
    }
    CHECK(wiped(receive_storage));
    auto reusable = std::move(a).close_for_reuse();
    CHECK(&reusable.get() == &inline_state.get());
    {
        auto restarted = noise::start_initiator<P>({}, std::move(reusable));
        REQUIRE(restarted.next_message());
        CHECK_FALSE(wiped(inline_state.get()));
    }
    CHECK(wiped(inline_state.get()));
}

TEST_CASE("Noise transport authenticates records and retries without advancing its receive nonce", "[noise][transport]")
{
    using P = noise::protocol<noise::nn>;
    auto a = noise::start_initiator<P>({});
    auto b = noise::start_responder<P>({});
    exchange_message(a, b, {});
    exchange_message(b, a, {});
    auto a_transport = std::move(a).split();
    auto b_transport = std::move(b).split();

    std::vector<std::byte> plaintext(65'535 - 16 + 1, std::byte{0x42});
    std::vector<std::byte> ciphertext(plaintext.size() + 16, std::byte{0xcc});
    CHECK(a_transport.send.seal_into(plaintext, ciphertext, std::nothrow) == std::unexpected(errc::crypto_failed));
    CHECK(std::ranges::all_of(ciphertext, [](std::byte value) { return value == std::byte{0xcc}; }));
    plaintext.pop_back();
    ciphertext.pop_back();
    REQUIRE(a_transport.send.seal_into(plaintext, ciphertext, std::nothrow));
    CHECK(ciphertext.size() == 65'535);

    std::vector<std::byte> received(plaintext.size(), std::byte{0xcc});
    auto const truncated = read_bytes{ciphertext}.first(ciphertext.size() - 1);
    CHECK(b_transport.receive.open_into(truncated, received, std::nothrow) == std::unexpected(errc::crypto_failed));
    CHECK(std::ranges::all_of(received, [](std::byte value) { return value == std::byte{0xcc}; }));
    ciphertext.back() ^= std::byte{1};
    CHECK_THROWS_AS(b_transport.receive.open_into(ciphertext, received), potassium::crypto_error);
    CHECK(std::ranges::all_of(received, [](std::byte value) { return value == std::byte{}; }));
    CHECK_FALSE(b_transport.receive.closed());
    ciphertext.back() ^= std::byte{1};
    REQUIRE(b_transport.receive.open_into(ciphertext, received, std::nothrow));
    CHECK(received == plaintext);

    std::array<std::byte, 16> encrypted_empty;
    a_transport.send.seal_into({}, encrypted_empty);
    b_transport.receive.open_into(encrypted_empty, {});
}

// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

#include <catch2/catch_test_macros.hpp>

import potassium.contrib.noise;
import potassium.core;
import potassium.dh;
import potassium.kdf;
import std;

using namespace potassium;

namespace noise = potassium::contrib::noise;

struct failing_split_hash;

template <>
struct noise::hash_traits<failing_split_hash> : noise::protocol<noise::nn>::hash
{
    static std::expected<void, errc> hkdf_into(scratch_type& scratch,
                                               std::span<std::byte const, digest_size> chaining_key,
                                               std::span<std::byte const> input,
                                               std::span<std::byte> out,
                                               std::nothrow_t const&) noexcept
    {
        if (input.empty())
        {
            std::ranges::fill(out, std::byte{0xa5});
            return std::unexpected(errc::crypto_failed);
        }
        return noise::protocol<noise::nn>::hash::hkdf_into(scratch, chaining_key, input, out, std::nothrow);
    }
};

namespace
{
bool wiped(std::span<std::byte const> bytes)
{
    return std::ranges::all_of(bytes, [](std::byte value) { return value == std::byte{}; });
}

void exchange_first_nn_message(auto& initiator, auto& responder)
{
    std::array<std::byte, 32> ephemeral;
    auto fields = std::array<std::span<std::byte>, 2>{ephemeral, {}};
    initiator.write_message_into({}, fields);
    auto const inputs = std::array<std::span<std::byte const>, 2>{ephemeral, {}};
    responder.read_message_into(inputs, {});
}
}  // namespace

TEST_CASE("HKDF-SHA-256 matches RFC 5869 with explicit salt and info", "[kdf][interop]")
{
    using algorithm = kdf::hkdf_sha256;
    // RFC 5869, Appendix A.1.
    auto input = std::array<std::byte, 22>{};
    input.fill(std::byte{0x0b});
    constexpr auto salt = hex_bytes("000102030405060708090a0b0c");
    using namespace std::string_view_literals;
    constexpr auto info = "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9"sv;
    constexpr auto expected_prk = hex_bytes("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    constexpr auto expected_output = hex_bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    key_buffer_storage<kdf::prk_tag<algorithm>> prk{for_overwrite};
    REQUIRE(kdf::extract_into<algorithm>(salt, input, prk, std::nothrow).has_value());
    CHECK(std::ranges::equal(prk.ref().bytes(), expected_prk));

    std::array<std::byte, expected_output.size()> output{};
    kdf::expand_into<algorithm>(prk, std::span{info}, output);
    CHECK(output == expected_output);
    output.fill(std::byte{});
    REQUIRE(kdf::expand_into<algorithm>(prk, info, output, std::nothrow).has_value());
    CHECK(output == expected_output);

    SECTION("String literals select text and sized character buffers preserve embedded zeros")
    {
        constexpr char literal[] = "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9";
        output.fill(std::byte{});
        kdf::expand_into<algorithm>(prk, literal, output);
        CHECK(output == expected_output);
        output.fill(std::byte{});
        REQUIRE(kdf::expand_into<algorithm>(prk, literal, output, std::nothrow).has_value());
        CHECK(output == expected_output);

        std::array<std::byte, expected_output.size()> reference;
        kdf::expand_into<algorithm>(prk, "a\0b"sv, reference);
        constexpr auto binary_info = std::array{'a', '\0', 'b'};
        REQUIRE(kdf::expand_into<algorithm>(prk, std::span{binary_info}, output, std::nothrow).has_value());
        CHECK(output == reference);
        kdf::expand_into<algorithm>(prk, "a\0b", output);
        CHECK(output != reference);
    }

    SECTION("Context can be omitted in either error interface")
    {
        std::array<std::byte, expected_output.size()> reference;
        REQUIRE(kdf::expand_into<algorithm>(prk, {}, reference, std::nothrow).has_value());
        kdf::expand_into<algorithm>(prk, output);
        CHECK(output == reference);
        output.fill(std::byte{});
        REQUIRE(kdf::expand_into<algorithm>(prk, output, std::nothrow).has_value());
        CHECK(output == reference);
    }

    SECTION("Expanding past the maximum preserves the caller's destination")
    {
        std::array<std::byte, kdf::hkdf_traits<algorithm>::output_size_max + 1> oversized;
        oversized.fill(std::byte{0xa5});
        REQUIRE(kdf::expand_into<algorithm>(prk, info, std::span{oversized}.first(oversized.size() - 1), std::nothrow).has_value());
        oversized.fill(std::byte{0xa5});
        CHECK(kdf::expand_into<algorithm>(prk, info, oversized, std::nothrow) == std::unexpected(errc::crypto_failed));
        CHECK_THROWS_AS(kdf::expand_into<algorithm>(prk, info, oversized), crypto_error);
        CHECK(kdf::expand_into<algorithm>(prk, oversized, std::nothrow) == std::unexpected(errc::crypto_failed));
        CHECK_THROWS_AS(kdf::expand_into<algorithm>(prk, oversized), crypto_error);
        CHECK(std::ranges::all_of(oversized, [](std::byte value) { return value == std::byte{0xa5}; }));
    }
}

TEST_CASE("Raw X25519 matches RFC 7748 and wipes output on rejection", "[dh][interop]")
{
    // RFC 7748, section 6.1.
    constexpr auto alice_private = hex_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    constexpr auto alice_public = hex_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    constexpr auto bob_public = hex_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    constexpr auto expected_shared = hex_bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    key_ref<dh::private_key_tag> const alice{alice_private};
    public_key<dh::x25519> pub;
    dh::public_key_into(alice, pub.storage);
    CHECK(pub.storage == alice_public);

    key_buffer_storage<dh::shared_secret_tag> shared{for_overwrite};
    REQUIRE(dh::agree_into(alice, public_key_ref<dh::x25519>{bob_public}, shared, std::nothrow).has_value());
    CHECK(std::ranges::equal(shared.ref().bytes(), expected_shared));

    SECTION("A low-order peer key fails and wipes shared material")
    {
        public_key<dh::x25519> const low_order;
        std::ranges::fill(shared.writable_bytes(), std::byte{0xa5});
        CHECK(dh::agree_into(alice, low_order, shared, std::nothrow) == std::unexpected(errc::crypto_failed));
        CHECK(wiped(shared.ref().bytes()));
        CHECK_THROWS_AS(dh::agree_into(alice, low_order, shared), crypto_error);
    }

    SECTION("Generated private keys match their public keys")
    {
        key_buffer_storage<dh::private_key_tag> generated{for_overwrite};
        REQUIRE(dh::generate_keypair_into(pub.storage, generated, std::nothrow).has_value());
        public_key<dh::x25519> derived;
        dh::public_key_into(generated, derived.storage);
        CHECK(pub.storage == derived.storage);
    }
}

TEST_CASE("A failed Noise Split derivation wipes final-message output and state", "[noise][failure]")
{
    using standard = noise::protocol<noise::nn>;
    using failing = noise::protocol<noise::nn, standard::dh_algorithm, standard::cipher_algorithm, failing_split_hash>;
    noise::inplace_handshake_state<failing> state;
    auto const state_bytes = std::as_bytes(std::span{&state.get(), 1});
    std::array<std::byte, 32> ephemeral;
    std::array<std::byte, 19> encrypted_payload;
    auto fields = std::array<std::span<std::byte>, 2>{ephemeral, encrypted_payload};
    auto const payload = hex_bytes("010203");

    SECTION("Final write fails after producing the wire fields")
    {
        auto initiator = noise::start_initiator<standard>({});
        auto responder = noise::start_responder<failing>({}, noise::handshake_state_storage<failing>{state.get()});
        exchange_first_nn_message(initiator, responder);
        REQUIRE_FALSE(wiped(state_bytes));
        ephemeral.fill(std::byte{0xa5});
        encrypted_payload.fill(std::byte{0xa5});

        CHECK(responder.write_message_into(payload, fields, std::nothrow) == std::unexpected(errc::crypto_failed));
        CHECK(wiped(ephemeral));
        CHECK(wiped(encrypted_payload));
        CHECK(wiped(state_bytes));
        CHECK_FALSE(responder.next_message());
        CHECK(std::move(responder).split(std::nothrow) == std::unexpected(errc::crypto_failed));
        auto storage = std::move(responder).close_for_reuse();
        CHECK(&storage.get() == &state.get());
    }

    SECTION("Final read fails after decrypting the payload")
    {
        auto initiator = noise::start_initiator<failing>({}, noise::handshake_state_storage<failing>{state.get()});
        auto responder = noise::start_responder<standard>({});
        exchange_first_nn_message(initiator, responder);
        REQUIRE_FALSE(wiped(state_bytes));
        responder.write_message_into(payload, fields);
        std::array<std::byte, payload.size()> plaintext;
        plaintext.fill(std::byte{0xa5});
        auto const inputs = std::array<std::span<std::byte const>, 2>{ephemeral, encrypted_payload};

        CHECK(initiator.read_message_into(inputs, plaintext, std::nothrow) == std::unexpected(errc::crypto_failed));
        CHECK(wiped(plaintext));
        CHECK(wiped(state_bytes));
        CHECK_FALSE(initiator.next_message());
        CHECK(std::move(initiator).split(std::nothrow) == std::unexpected(errc::crypto_failed));
        auto storage = std::move(initiator).close_for_reuse();
        CHECK(&storage.get() == &state.get());
    }
}

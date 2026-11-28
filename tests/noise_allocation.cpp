// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

#include <catch2/catch_test_macros.hpp>

import potassium.contrib.noise;
import std;

namespace
{
namespace noise = potassium::contrib::noise;
using protocol = noise::protocol<noise::nn>;

std::size_t allocation_calls = 0;
std::size_t calls_until_failure = 0;

bool reject_allocation() noexcept
{
    ++allocation_calls;
    return calls_until_failure != 0 && --calls_until_failure == 0;
}

class fail_guarded_allocation
{
    std::size_t first_call_ = allocation_calls;

public:
    explicit fail_guarded_allocation(std::size_t index) noexcept { calls_until_failure = index; }

    ~fail_guarded_allocation() { calls_until_failure = 0; }

    fail_guarded_allocation(fail_guarded_allocation const&) = delete;
    fail_guarded_allocation& operator=(fail_guarded_allocation const&) = delete;

    std::size_t calls() const noexcept { return allocation_calls - first_call_; }
};

void finish_nn(noise::initiator_handshake<protocol>& initiator, noise::responder_handshake<protocol>& responder)
{
    using writable_field = std::span<std::byte>;
    using readable_field = std::span<std::byte const>;
    std::array<std::byte, 32> ephemeral;
    std::array<std::byte, 16> tag;

    std::array<writable_field, 2> first_out{ephemeral, writable_field{}};
    std::array<readable_field, 2> first_in{ephemeral, readable_field{}};
    initiator.write_message_into({}, first_out);
    responder.read_message_into(first_in, {});

    std::array<writable_field, 2> second_out{ephemeral, tag};
    std::array<readable_field, 2> second_in{ephemeral, tag};
    responder.write_message_into({}, second_out);
    initiator.read_message_into(second_in, {});
}
}  // namespace

extern "C" void* __real_sodium_malloc(std::size_t size);
extern "C" void* __real_sodium_allocarray(std::size_t count, std::size_t size);

extern "C" void* __wrap_sodium_malloc(std::size_t size)
{
    return reject_allocation() ? nullptr : __real_sodium_malloc(size);
}

extern "C" void* __wrap_sodium_allocarray(std::size_t count, std::size_t size)
{
    return reject_allocation() ? nullptr : __real_sodium_allocarray(count, size);
}

TEST_CASE("Guarded Noise startup reports allocation failure for either role", "[noise][allocation]")
{
    SECTION("initiator")
    {
        fail_guarded_allocation failure{1};
        CHECK(noise::start_initiator<protocol>({}, std::nothrow) == std::unexpected(potassium::errc::allocation_failed));
        CHECK(failure.calls() == 1);
    }

    SECTION("responder")
    {
        fail_guarded_allocation failure{1};
        CHECK(noise::start_responder<protocol>({}, std::nothrow) == std::unexpected(potassium::errc::allocation_failed));
        CHECK(failure.calls() == 1);
    }
}

TEST_CASE("A Noise handshake can retry split after either guarded allocation fails", "[noise][allocation]")
{
    auto initiator = noise::start_initiator<protocol>({});
    auto responder = noise::start_responder<protocol>({});
    finish_nn(initiator, responder);

    for (std::size_t index : {1u, 2u})
    {
        fail_guarded_allocation failure{index};
        CHECK(std::move(initiator).split(std::nothrow) == std::unexpected(potassium::errc::allocation_failed));
        CHECK(failure.calls() == index);
    }

    auto initiator_transport = std::move(initiator).split();
    auto responder_transport = std::move(responder).split();
    CHECK(initiator_transport.handshake_hash == responder_transport.handshake_hash);
    std::array<std::byte, 16> ciphertext;
    initiator_transport.send.seal_into({}, ciphertext);
    responder_transport.receive.open_into(ciphertext, {});
}

TEST_CASE("Noise can reuse guarded storage for a new exchange without allocating", "[noise][allocation]")
{
    auto initiator = noise::start_initiator<protocol>({});
    auto responder = noise::start_responder<protocol>({});
    finish_nn(initiator, responder);

    auto initiator_transport = std::move(initiator).split();
    auto responder_transport = std::move(responder).split();
    auto initiator_storage = std::move(initiator).close_for_reuse();
    auto responder_storage = std::move(responder).close_for_reuse();
    auto initiator_send_storage = std::move(initiator_transport.send).close_for_reuse();
    auto initiator_receive_storage = std::move(initiator_transport.receive).close_for_reuse();
    auto responder_send_storage = std::move(responder_transport.send).close_for_reuse();
    auto responder_receive_storage = std::move(responder_transport.receive).close_for_reuse();

    fail_guarded_allocation failure{1};
    initiator = noise::start_initiator<protocol>({}, std::move(initiator_storage));
    responder = noise::start_responder<protocol>({}, std::move(responder_storage));
    finish_nn(initiator, responder);
    initiator_transport = std::move(initiator).split(std::move(initiator_send_storage), std::move(initiator_receive_storage));
    responder_transport = std::move(responder).split(std::move(responder_send_storage), std::move(responder_receive_storage));
    CHECK(initiator_transport.handshake_hash == responder_transport.handshake_hash);

    std::array<std::byte, 16> ciphertext;
    initiator_transport.send.seal_into({}, ciphertext);
    responder_transport.receive.open_into(ciphertext, {});
    CHECK(failure.calls() == 0);
}

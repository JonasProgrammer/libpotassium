// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

import potassium.core;
import potassium.contrib;
import std;

namespace scram = potassium::contrib::scram_sha256;

namespace
{
struct server_record
{
    std::array<std::byte, potassium::key_size_v<scram::server_verifier::key_tag>> verifier;
    std::vector<std::byte> salt;
    std::uint32_t iterations;

    auto verifier_ref() const& noexcept { return scram::server_verifier_ref{verifier}; }

    auto verifier_ref() const&& = delete ("A verifier view can dangle when borrowed from a temporary record");
};

bool plain_scram(scram::cached_client_credentials const& cache, server_record const& account)
{
    scram::client_exchange client;
    scram::server_exchange server;
    auto client_first = client.start("user");
    std::println("client_first: {}", client_first);
    if (server.receive_client_first(client_first) != "user") return false;

    auto server_first = server.challenge(account.verifier_ref(), account.salt, account.iterations);
    std::println("server_first: {}", server_first);
    auto client_final = client.respond(server_first, cache);
    std::println("client_final: {}", client_final);
    auto server_final = server.finish(client_final);
    std::println("server_final: {}", server_final);
    client.finish(server_final);
    std::println("SCRAM-SHA-256 authenticated the client and server");
    return true;
}

bool scram_with_channel_binding(scram::cached_client_credentials const& cache, server_record const& account)
{
    // Each peer obtains fresh exporter bytes independently from the current TLS connection.
    constexpr std::array<std::byte, 32> demo_exporter{};
    scram::channel_binding binding{"tls-exporter", demo_exporter};
    constexpr scram::mechanism_offer offered{.sha256 = true, .sha256_plus = true};

    scram::client_exchange client;
    scram::server_exchange server;
    auto client_first = client.start("user", {.offered = offered, .binding = binding, .require_channel_binding = true});
    std::println("client_first: {}", client_first.message);
    auto username = server.receive_client_first(client_first.message, {.selected = client_first.selected, .advertised = offered, .binding = binding});
    if (username != "user") return false;

    auto server_first = server.challenge(account.verifier_ref(), account.salt, account.iterations);
    std::println("server_first: {}", server_first);
    auto client_final = client.respond(server_first, cache);
    std::println("client_final: {}", client_final);
    auto server_final = server.finish(client_final);
    std::println("server_final: {}", server_final);
    client.finish(server_final);
    std::println("SCRAM-SHA-256-PLUS authenticated the client and server");
    return true;
}
}  // namespace

int main()
{
    potassium::init();

    // Derive once at enrollment. Protect the client's cached keys like the password.
    std::array<std::byte, 16> salt;
    potassium::random_fill(salt);
    constexpr auto iterations = scram::recommended_min_iterations;
    auto credentials = scram::derive_client_credentials("pencil", salt, iterations);
    scram::cached_client_credentials cache{credentials, salt, iterations};

    auto const account = [&]
    {
        server_record record{.verifier = {}, .salt = std::vector{std::from_range, salt}, .iterations = iterations};
        // The server stores only the verifier, salt and iteration count for this user.
        // The server verifier is protected, but we'd store the raw bytes (potentially with wrapping),
        // so we simulate this here.
        scram::make_server_verifier_into(credentials, scram::server_verifier_out{record.verifier});
        return record;
    }();

    if (!plain_scram(cache, account)) return 1;
    if (!scram_with_channel_binding(cache, account)) return 1;
}

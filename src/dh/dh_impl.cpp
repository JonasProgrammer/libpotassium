// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>
#include <cassert>

module potassium.dh;

import potassium.internal;
import std;

namespace potassium::dh
{
namespace
{
using internal::disjoint_bytes;
using internal::sodium_bytes;
using internal::unwrap;

static_assert(algorithm_traits<x25519>::public_key_size == crypto_scalarmult_curve25519_BYTES);
static_assert(algorithm_traits<x25519>::shared_secret_size == crypto_scalarmult_curve25519_BYTES);
static_assert(algorithm_traits<x25519>::secret_key_size == crypto_scalarmult_curve25519_SCALARBYTES);
}  // namespace

std::expected<void, errc> generate_keypair_into(public_key_out pub, key_out<private_key_tag> key, std::nothrow_t const&) noexcept
{
    assert(disjoint_bytes(pub, key.bytes()));
    random_fill(key.bytes());
    auto result = public_key_into(key_ref<private_key_tag>{key.bytes()}, pub, std::nothrow);
    if (!result) wipe(key.bytes());
    return result;
}

void generate_keypair_into(public_key_out pub, key_out<private_key_tag> key)
{
    unwrap(generate_keypair_into(pub, key, std::nothrow));
}

std::expected<void, errc> public_key_into(key_ref<private_key_tag> key, public_key_out pub, std::nothrow_t const&) noexcept
{
    assert(disjoint_bytes(pub, key.bytes()));
    if (crypto_scalarmult_curve25519_base(sodium_bytes(pub.data()), sodium_bytes(key.bytes().data())) != 0)
    {
        wipe(pub);
        return std::unexpected(errc::crypto_failed);
    }
    return {};
}

void public_key_into(key_ref<private_key_tag> key, public_key_out pub)
{
    unwrap(public_key_into(key, pub, std::nothrow));
}

std::expected<void, errc> agree_into(key_ref<private_key_tag> key, public_key_ref<x25519> peer, key_out<shared_secret_tag> out, std::nothrow_t const&) noexcept
{
    auto shared = out.bytes();
    assert(disjoint_bytes(shared, key.bytes()));
    assert(disjoint_bytes(shared, peer.bytes()));
    if (crypto_scalarmult_curve25519(sodium_bytes(shared.data()), sodium_bytes(key.bytes().data()), sodium_bytes(peer.bytes().data())) != 0)
    {
        wipe(shared);
        return std::unexpected(errc::crypto_failed);
    }
    return {};
}

void agree_into(key_ref<private_key_tag> key, public_key_ref<x25519> peer, key_out<shared_secret_tag> out)
{
    unwrap(agree_into(key, peer, out, std::nothrow));
}
}  // namespace potassium::dh

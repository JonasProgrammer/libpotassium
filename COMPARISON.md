<!-- SPDX-FileCopyrightText: 2026 libpotassium team -->
<!-- SPDX-License-Identifier: BSL-1.0 -->

# libpotassium coverage of libsodium

This comparison follows the [libsodium manual](https://libsodium.gitbook.io/doc) and its [table of contents](https://github.com/jedisct1/libsodium-doc/blob/master/SUMMARY.md).
Coverage describes operations available through the [public potassium module](src/libpotassium.cpp).

| Coverage | Meaning |
| --- | --- |
| ✅ Supported | Callers can perform the listed operation. |
| 🟡 Partial | The wrapper exposes a subset of the operation or its options. |
| ❌ Unwrapped | No public wrapper exists. |
| 🚫 Omitted by design | The wrapper deliberately excludes this interface. |
| 📖 Guidance | The upstream topic describes application responsibilities. |

## Introduction, installation and usage

The introduction, installation, quickstart and FAQ, projects, commercial support and language bindings are informational chapters.
For the C++ build requirements and module imports, see the [project README](README.md).

| Upstream topic | Coverage | C++ interface or gap |
| --- | --- | --- |
| Usage and initialization | ✅ Supported | Call `potassium::init()` or check the Boolean result of `init(std::nothrow)`. |
| Version information | 🟡 Partial | `sodium_version_string` identifies the build-time headers, alongside the wrapper's own version strings. |
| Runtime configuration | ❌ Unwrapped | No public misuse-handler registration or CPU feature queries. |

## Helpers, padding, secure memory and generating random data

The [core design](docs/design/core.md) describes ownership and wiping, and the [hash design](docs/design/hash.md) specifies constant-time comparison for typed results.

| Upstream topic | Coverage | C++ interface or gap |
| --- | --- | --- |
| Constant-time comparison | ✅ Supported | `constant_time_equal` compares byte spans, and digests and tags of matching type provide constant-time equality. |
| Hexadecimal encoding and decoding | ✅ Supported | `bin2hex` and `hex2bin` convert caller-owned buffers at compile time or through libsodium at runtime. |
| Base64 encoding and decoding | ✅ Supported | `bin2base64` and `base642bin` convert caller-owned buffers at compile time or through libsodium at runtime, with all four variants. |
| Other helpers | ✅ Supported | `compare_le`, `increment_le`, `add_le`, `sub_le`, `is_zero` and `wipe_stack` expose the remaining helpers. |
| Padding | ✅ Supported | `pad` applies ISO/IEC 7816-4 padding in place and `unpad` validates it and returns the message prefix. |
| Memory wiping and locking | ✅ Supported | `wipe` erases a byte span and `mlock_guard` locks caller-owned storage and wipes it on release. |
| Guarded heap | ✅ Supported | `raw_allocator`, `allocator<T>` and the PMR `memory_resource` expose guarded allocation, also used by confidential owners. |
| Page protection changes | ✅ Supported | `raw_allocator::protect` changes the access mode of a guarded allocation. |
| Random data | ✅ Supported | `random_fill` fills a span with secure random bytes or with deterministic bytes from a typed seed. |
| Other RNG operations | ✅ Supported | `random_uint32` and `random_uniform` generate integers, and `random_stir` and `random_close` manage generator resources. |

## Secret-key cryptography

See the [SecretBox design](docs/design/secretbox.md), [AEAD design](docs/design/aead.md), [secretstream design](docs/design/secretstream.md) and [authentication design](docs/design/hash.md#hmac-authentication) for the supported interfaces and wire formats.

| Upstream topic | Coverage | C++ interface or gap |
| --- | --- | --- |
| Authenticated encryption, combined mode | ✅ Supported | `secretbox::seal` and `open` use XSalsa20-Poly1305 by default and also support XChaCha20-Poly1305. |
| Detached SecretBox | ✅ Supported | `secretbox::seal_detached`, `open_detached` and their caller-buffer forms support both SecretBox algorithms with separate typed MACs. |
| Original NaCl SecretBox | 🚫 Omitted by design | The easy interface accepts ordinary plaintext and produces a MAC followed by encrypted bytes, eliminating the legacy caller-supplied zero prefixes. |
| Encrypted streams and file encryption | ✅ Supported | `secretstream::start_push` and `start_pull` manage guarded state, authenticated record tags, finalization and rekeying. |
| Encrypting related messages | 📖 Guidance | Applications frame ordered secretstream records, or manage ordering, replay and nonces when using independent boxes. |
| Authentication | ✅ Supported | `auth::authenticate`, `authenticate_into` and `verify` cover `crypto_auth`, including its default truncated HMAC-SHA-512 tag. |
| AEAD, ChaCha family | ✅ Supported | `aead` wraps the original and IETF ChaCha20-Poly1305 variants and defaults to IETF XChaCha20-Poly1305, each in combined and detached mode with associated data. |
| AEAD, AEGIS and AES | ✅ Supported | `aead` provides combined and detached AEGIS-128L, AEGIS-256 and AES256-GCM, including runtime AES256-GCM availability and reusable precomputation. |
| IP address encryption | ❌ Unwrapped | No address-encryption or decryption API. |

## Public-key cryptography

The [Box design](docs/design/pk-authenticated.md) covers authenticated and anonymous encryption, and the [signature design](docs/design/sign.md) and [KEM design](docs/design/kem.md) cover Ed25519 and X-Wing.
Authenticated Box follows the [core message contract](docs/design/core.md#message-and-operation-conventions) for explicit and generated nonces.

| Upstream topic | Coverage | C++ interface or gap |
| --- | --- | --- |
| Authenticated encryption | ✅ Supported | `box::seal` and `open` support Curve25519 with XSalsa20-Poly1305 or XChaCha20-Poly1305, directly or with a key from `box::precompute`. |
| Key pairs | ✅ Supported | `box::generate_keypair` and `generate_keypair_into` cover random and seeded key generation for both Box algorithms. |
| Detached Box | ✅ Supported | `box::seal_detached`, `open_detached` and their caller-buffer forms support both Box algorithms directly or with precomputed keys. |
| Original NaCl Box | 🚫 Omitted by design | Direct and precomputed operations use the easy format, eliminating the zero-padding contract of the legacy Box calls. |
| Signatures | ✅ Supported | `sign` provides random and seeded Ed25519 key pairs, key extraction, signed messages, detached signatures and multipart Ed25519ph. |
| Sealed boxes | ✅ Supported | `box::seal_anonymous` and `open_anonymous` wrap the native anonymous formats for both Box algorithms. |
| Key encapsulation | ✅ Supported | `kem` provides random and seeded X-Wing key pairs, encapsulation and decapsulation. |

## Hashing

The [hash design](docs/design/hash.md) describes one-shot calls, streaming state, digest sizes and typed keys.

| Upstream topic | Coverage | C++ interface or gap |
| --- | --- | --- |
| Generic hashing | ✅ Supported | Keyed and unkeyed BLAKE2b support one-shot and multipart input with 16 to 64 output bytes (default 32). |
| BLAKE2b parameters | 🟡 Partial | Digest and key lengths are type parameters, with no salt or personalization interface. |
| Short-input hashing | ❌ Unwrapped | No SipHash interface. |
| Extendable output functions | ❌ Unwrapped | No SHAKE or TurboSHAKE, including incremental output. |

HMAC and keyed BLAKE2b deliberately share the keyed streaming interface `hash::keyed_hasher<A>`.
The algorithm tag selects the construction and types the resulting authentication tag.
For one-shot calls, keyed BLAKE2b uses `hash::hash` and HMAC uses `auth::authenticate`, with `auth::verify` for constant-time wire-tag verification.
HMAC one-shot keys are 32 bytes, while a stream accepts an explicit key span of any length.
See [HMAC authentication](docs/design/hash.md#hmac-authentication).

## Password hashing, key derivation and key exchange

| Upstream chapter | Coverage | C++ interface or gap |
| --- | --- | --- |
| Password hashing | ❌ Unwrapped | No Argon2 password-based key derivation, encoded password hashes, verification or rehash checks. |
| Key derivation | ❌ Unwrapped | No `crypto_kdf` context and subkey-ID API. |
| HKDF | 🟡 Partial | `potassium.kdf` provides one-shot extract and expand with SHA-256 and SHA-512. |
| Key exchange | ❌ Unwrapped | No `crypto_kx` client/server directional session keys. |

## Advanced

The [hash design](docs/design/hash.md#choosing-the-construction) lists the supported SHA and HMAC tags, output lengths and state types.

| Upstream topic | Coverage | C++ interface or gap |
| --- | --- | --- |
| SHA-2 | ✅ Supported | SHA-256 and SHA-512, one-shot and streaming. |
| SHA-3 | ✅ Supported | SHA3-256 and SHA3-512, one-shot and streaming. |
| ML-KEM768 | ❌ Unwrapped | No standalone post-quantum KEM. |
| HMAC-SHA-2 | ✅ Supported | HMAC-SHA-256, HMAC-SHA-512 and HMAC-SHA-512 truncated to 256 bits, one-shot and streaming. |
| Scrypt | ❌ Unwrapped | No high-level password interface or low-level scrypt derivation. |
| Point/scalar multiplication | ✅ Supported | `potassium.dh` generates X25519 key pairs, derives public keys and writes raw shared material into typed caller storage. |
| One-time authentication | ❌ Unwrapped | No standalone Poly1305 computation or verification. |
| Stream ciphers | ❌ Unwrapped | No raw keystream or XOR operations for ChaCha20, XChaCha20, Salsa20 or XSalsa20. |
| Ed25519 to Curve25519 | ❌ Unwrapped | No public or secret key conversion. |
| Finite field arithmetic and Ristretto | ❌ Unwrapped | No public Ed25519 or Ristretto255 point and scalar operations. |
| Keccak-f[1600] | ❌ Unwrapped | No public permutation or low-level state operations. |
| Custom RNG | ❌ Unwrapped | No registration of a process-wide randombytes implementation. |

## Internals and roadmap

These upstream chapters describe implementation choices and future work.
The tables record the current public interface and make no commitment about future wrappers.

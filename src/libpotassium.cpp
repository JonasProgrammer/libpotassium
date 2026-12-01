// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @mainpage <a href="https://jonasprogrammer.github.io/libpotassium/">libpotassium</a> API reference
///
/// Import @c potassium for the main library or use a narrower module shown on each topic page.
/// Call @ref potassium::init() successfully before using the library.
///
/// @code{.cpp}
/// import potassium;
///
/// int main()
/// {
///     potassium::init();
/// }
/// @endcode
///
/// @section api_topics Browse by task
///
/// | Task | API |
/// | ---- | --- |
/// | Initialize, generate keys, or protect sensitive memory | @ref potassium_core |
/// | Encrypt messages with a shared key and associated data | @ref potassium_aead |
/// | Encrypt messages with a shared key | @ref potassium_secretbox |
/// | Encrypt an ordered sequence of records | @ref potassium_secretstream |
/// | Encrypt with public keys, including anonymous sealed messages | @ref potassium_box |
/// | Sign or verify messages | @ref potassium_sign |
/// | Hash a message or an incremental stream | @ref potassium_hash |
/// | Compute or verify an HMAC | @ref potassium_auth |
/// | Agree on shared material or derive keys | @ref potassium_dh and @ref potassium_kdf |
/// | Establish a shared secret with a recipient's public key | @ref potassium_kem |
/// | Use a protocol supplied by Contrib | @ref potassium_contrib |
///
/// @section api_conventions Calling conventions
///
/// Byte spans borrow caller-owned storage.
/// The @c _into functions write into caller-supplied destinations.
/// Consult each operation for the required sizes and allowed overlap.
///
/// For fallible cryptographic operations, the @c std::nothrow overload returns a
/// @c std::expected carrying a value or an @ref potassium::errc.
/// The throwing overload reports cryptographic failure with @ref potassium::crypto_error
/// and allocation failure with @c std::bad_alloc.

/// @brief Complete libpotassium API, including version information.
export module potassium;

export import :base;

export import potassium.core;

export import potassium.aead;
export import potassium.auth;
export import potassium.box;
export import potassium.contrib;
export import potassium.dh;
export import potassium.kdf;
export import potassium.kem;
export import potassium.secretbox;
export import potassium.secretstream;
export import potassium.sign;

export import potassium.hash;

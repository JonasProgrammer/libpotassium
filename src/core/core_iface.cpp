// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @defgroup potassium_core Core facilities
/// @brief Initialization, errors, binary codecs, byte helpers, random data, typed keys, and secure storage.
///
/// Import @c potassium.core or @c potassium.
/// Call @ref potassium::init() before using the API.
/// The version constants are available through @c potassium.

/// @brief Core functionality shared by the cryptographic modules.
/// @see potassium_core
export module potassium.core;

export import :memory;
export import :crypto;
export import :hex;
export import :base64;
export import :helpers;

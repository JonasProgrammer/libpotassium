// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @defgroup potassium_contrib Contrib
/// @brief Constructions that extend the libsodium API.
/// @details Import `potassium.contrib` or `potassium` for SCRAM.
/// Experimental Noise has a separate module and library.

/// @brief Cryptographic constructions beyond the libsodium API.
export module potassium.contrib;

export import :scram_sha256;

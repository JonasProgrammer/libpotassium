// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

/// @defgroup potassium_noise Experimental Noise
/// @ingroup potassium_contrib
/// @brief Experimental Noise handshakes and ordered transport.
/// @details Link `potassium::noise` and import `potassium.contrib.noise`.
/// Choose a pattern explicitly using @ref potassium_noise_suite "a protocol suite", then use
/// @ref potassium_noise_handshake "the handshake API" followed by @ref potassium_noise_transport "ordered transport".
/// Your application frames messages, sets a peer identity policy, and decides which handshake payloads
/// may be sent or accepted based on the chosen pattern.

/// @brief Noise handshakes and ordered transport over caller-supplied message fields.
export module potassium.contrib.noise;

export import potassium.core;
export import :handshake;

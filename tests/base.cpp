// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

#include <catch2/catch_test_macros.hpp>

import potassium.core;
import std;

namespace
{
using namespace potassium::literals;

static_assert("00aFff"_hex_bytes == std::array{std::byte{0x00}, std::byte{0xaf}, std::byte{0xff}});
static_assert(potassium::hex_bytes("00aFff") == "00aFff"_hex_bytes);
static_assert(""_hex_bytes.empty());

constexpr bool hex_round_trip()
{
    constexpr std::array input{std::byte{0x00}, std::byte{0xaf}, std::byte{0xff}};
    std::array<char, 8> hex;
    hex.back() = '!';
    if (potassium::bin2hex(input, hex) != "00afff" || hex[6] != '\0' || hex[7] != '!') return false;

    std::array<std::byte, 4> bin{};
    auto decoded = potassium::hex2bin(" 00:aF:FF ", bin, std::string{": "});
    return std::ranges::equal(decoded, input) && decoded.data() == bin.data();
}

constexpr bool hex_parse_boundaries()
{
    std::array<std::byte, 2> bin{};
    constexpr std::string_view hex = "aB:!";
    char const* end = nullptr;
    auto prefix = potassium::hex2bin(hex, bin, ":", &end, std::nothrow);
    if (!prefix || prefix->size() != 1 || bin[0] != std::byte{0xab} || end != hex.data() + 3) return false;
    if (potassium::hex2bin(hex, bin, ":", std::nothrow) != std::unexpected(potassium::errc::crypto_failed)) return false;

    constexpr std::string_view split_byte = "a:B";
    auto incomplete = potassium::hex2bin(split_byte, bin, ":", &end, std::nothrow);
    if (incomplete != std::unexpected(potassium::errc::crypto_failed) || end != split_byte.data()) return false;
    if (potassium::hex2bin("ff", {}, std::nothrow) != std::unexpected(potassium::errc::crypto_failed)) return false;

    constexpr std::string_view embedded_null{"ab\0cd", 5};
    auto stopped = potassium::hex2bin(embedded_null, bin, "", &end, std::nothrow);
    if (!stopped || stopped->size() != 1 || (*stopped)[0] != std::byte{0xab} || end != embedded_null.data() + 2) return false;
    if (potassium::hex2bin(embedded_null, bin, ":", std::nothrow) != std::unexpected(potassium::errc::crypto_failed)) return false;

    constexpr std::string_view null_midbyte{"a\0b", 3};
    auto incomplete_at_null = potassium::hex2bin(null_midbyte, bin, ":", &end, std::nothrow);
    if (incomplete_at_null != std::unexpected(potassium::errc::crypto_failed) || end != null_midbyte.data()) return false;

    char terminator = '!';
    if (!potassium::bin2hex({}, std::span{&terminator, 1}).empty() || terminator != '\0') return false;
    auto empty = potassium::hex2bin({}, {}, nullptr, &end, std::nothrow);
    return empty && empty->empty() && end == nullptr;
}

static_assert(hex_round_trip());
static_assert(hex_parse_boundaries());
}  // namespace

TEST_CASE("Multi-init works", "[base]")
{
    CHECK(potassium::init(std::nothrow));
    CHECK(potassium::init(std::nothrow));
    CHECK_NOTHROW(potassium::init());
    CHECK_NOTHROW(potassium::init());
}

TEST_CASE("Hex conversion works at runtime", "[base]")
{
    CHECK(hex_round_trip());
    CHECK(hex_parse_boundaries());
    std::array<std::byte, 1> bin;
    CHECK_THROWS_AS(potassium::hex2bin("f", bin), potassium::crypto_error);
}

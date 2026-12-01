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

constexpr bool hex_all_byte_values()
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::array<std::byte, 256> input;
    std::array<char, 2 * input.size() + 1> hex;
    for (std::size_t index = 0; index < input.size(); ++index) input[index] = static_cast<std::byte>(index);

    auto const text = potassium::bin2hex(input, hex);
    if (text.data() != hex.data() || text.size() != hex.size() - 1 || hex.back() != '\0') return false;
    for (std::size_t index = 0; index < input.size(); ++index)
    {
        if (text[2 * index] != digits[index / 16] || text[2 * index + 1] != digits[index % 16]) return false;
    }
    for (char& digit : hex)
    {
        if (digit >= 'a' && digit <= 'f') digit = static_cast<char>('A' + (digit - 'a'));
    }

    std::array<std::byte, input.size()> output;
    auto const decoded = potassium::hex2bin(text, output, std::nothrow);
    return decoded && decoded->data() == output.data() && std::ranges::equal(*decoded, input);
}

struct hex_decode_case
{
    std::string_view input;
    char const* ignore;
    std::size_t capacity;
    bool success;
    std::string_view written;
    std::optional<std::size_t> stop{};
};

constexpr std::array hex_decode_cases{
        hex_decode_case{" : ", ": ", 0, true, ""},
        hex_decode_case{" !", " ", 0, true, "", 1},
        hex_decode_case{" A0:1f ", ": ", 2, true, "\xa0\x1f"},
        hex_decode_case{"ab", "ab", 3, true, "\xab"},
        hex_decode_case{"ab:cd", ":", 1, false, "\xab", 3},
        hex_decode_case{"ab:cd", ":", 1, false, "\xab"},
        hex_decode_case{"ab:c", ":", 3, false, "\xab", 3},
        hex_decode_case{"ab:!", ":", 3, false, "\xab"},
        hex_decode_case{std::string_view{"ab \0cd", 6}, " ", 3, true, "\xab", 3},
        hex_decode_case{std::string_view{"ab\0cd", 5}, nullptr, 3, false, "\xab"},
};

constexpr bool check_hex_decode_case(hex_decode_case const& test)
{
    constexpr auto sentinel = std::byte{0x55};
    std::array<std::byte, 4> output;
    output.fill(sentinel);
    auto const destination = std::span{output}.first(test.capacity);
    char const* end = nullptr;
    auto const result = potassium::hex2bin(test.input, destination, test.ignore, test.stop ? &end : nullptr, std::nothrow);
    if (test.success)
    {
        if (!result || result->data() != destination.data() || result->size() != test.written.size()) return false;
    }
    else if (result != std::unexpected(potassium::errc::crypto_failed))
        return false;

    if (test.stop && end != test.input.data() + *test.stop) return false;
    for (std::size_t index = 0; index < test.written.size(); ++index)
    {
        if (output[index] != static_cast<std::byte>(test.written[index])) return false;
    }
    return std::ranges::all_of(std::span{output}.subspan(test.written.size()), [=](std::byte byte) { return byte == sentinel; });
}

static_assert(hex_round_trip());
static_assert(hex_parse_boundaries());
static_assert(hex_all_byte_values());
static_assert(std::ranges::all_of(hex_decode_cases, check_hex_decode_case));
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

TEST_CASE("Hex conversion agrees at compile time and runtime", "[base][hex]")
{
    CHECK(hex_all_byte_values());
    for (auto const& test : hex_decode_cases)
    {
        CAPTURE(test.input, test.capacity, test.success, test.stop.has_value());
        CHECK(check_hex_decode_case(test));
    }
}

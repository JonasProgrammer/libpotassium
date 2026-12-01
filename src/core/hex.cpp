// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.core:hex;
import :crypto;
import std;

namespace potassium::detail
{
void bin2hex_runtime(std::span<std::byte const> bin, std::span<char> hex) noexcept;
std::expected<std::span<std::byte>, errc> hex2bin_runtime(std::string_view hex, std::span<std::byte> bin, char const* ignore, char const** hex_end) noexcept;

/// @cond INTERNAL
template <std::size_t N>
struct hex_literal
{
    char text[N];

    consteval hex_literal(char const (&literal)[N]) noexcept { std::ranges::copy(literal, text); }
};
/// @endcond

consteval void bin2hex_consteval(std::span<std::byte const> bin, std::span<char> hex) noexcept
{
    if (hex.empty() || bin.size() > (hex.size() - 1) / 2) std::abort();

    constexpr std::string_view digits = "0123456789abcdef";
    for (auto byte : bin)
    {
        auto value = std::to_integer<unsigned int>(byte);
        hex[0] = digits[value >> 4];
        hex[1] = digits[value & 0xf];
        hex = hex.subspan(2);
    }
    hex.front() = '\0';
}

constexpr int hex_digit(char c) noexcept
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

consteval std::expected<std::span<std::byte>, errc> hex2bin_consteval(std::string_view hex, std::span<std::byte> bin, char const* ignore, char const** hex_end) noexcept
{
    std::string_view ignored = ignore ? std::string_view{ignore} : std::string_view{};
    std::size_t written = 0;
    bool invalid_byte = false;
    while (!hex.empty())
    {
        auto high = hex_digit(hex.front());
        if (high < 0)
        {
            if (ignored.contains(hex.front()))
            {
                hex.remove_prefix(1);
                continue;
            }
            break;
        }

        auto low = hex.size() >= 2 ? hex_digit(hex[1]) : -1;
        if (written == bin.size() || low < 0)
        {
            invalid_byte = true;
            break;
        }
        bin[written++] = static_cast<std::byte>((high << 4) | low);
        hex.remove_prefix(2);
    }

    if (hex_end) *hex_end = hex.data();
    if (invalid_byte || (!hex_end && !hex.empty())) return std::unexpected(errc::crypto_failed);
    return bin.first(written);
}
}  // namespace potassium::detail

export namespace potassium
{
/// @ingroup potassium_core
/// Encode bytes as lowercase hexadecimal followed by a null terminator.
/// @pre The destination holds at least 2 * bin.size() + 1 characters and does not overlap the input.
/// @return A view of the encoded characters excluding the terminator.
constexpr std::string_view bin2hex(std::span<std::byte const> bin, std::span<char> hex) noexcept
{
    if consteval
    {
        detail::bin2hex_consteval(bin, hex);
    }
    else
    {
        detail::bin2hex_runtime(bin, hex);
    }
    return {hex.data(), bin.size() * 2};
}

/// @ingroup potassium_core
/// Decode hexadecimal into caller-owned storage, accepting either case.
/// @param hex Encoded input.
/// @param[out] bin Destination for decoded bytes.
/// @param ignore Null or a null-terminated set of characters to skip between bytes and at either end.
/// An embedded null in the input is never skipped.
/// @param[out] hex_end Optional stopping position. Pass null to require the entire input to be consumed.
/// @pre The destination does not overlap the input or the ignore string.
/// @return A span of the bytes written, or errc::crypto_failed on an incomplete byte, insufficient space,
/// or unconsumed input when hex_end is null. Failure may leave a decoded prefix in the destination.
constexpr std::expected<std::span<std::byte>, errc> hex2bin(std::string_view hex, std::span<std::byte> bin, char const* ignore, char const** hex_end, std::nothrow_t) noexcept
{
    if consteval
    {
        return detail::hex2bin_consteval(hex, bin, ignore, hex_end);
    }
    else
    {
        return detail::hex2bin_runtime(hex, bin, ignore, hex_end);
    }
}

/// @ingroup potassium_core
/// Decode hexadecimal with a string of ignored characters.
/// @see potassium::hex2bin(std::string_view, std::span<std::byte>, char const*, char const**, std::nothrow_t) for buffer and parsing semantics.
constexpr std::expected<std::span<std::byte>, errc> hex2bin(std::string_view hex, std::span<std::byte> bin, std::string const& ignore, char const** hex_end, std::nothrow_t) noexcept
{
    return hex2bin(hex, bin, ignore.c_str(), hex_end, std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with an optional null-terminated set of ignored characters.
constexpr std::expected<std::span<std::byte>, errc> hex2bin(std::string_view hex, std::span<std::byte> bin, char const* ignore, std::nothrow_t) noexcept
{
    return hex2bin(hex, bin, ignore, nullptr, std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with the supplied set of ignored characters.
constexpr std::expected<std::span<std::byte>, errc> hex2bin(std::string_view hex, std::span<std::byte> bin, std::string const& ignore, std::nothrow_t) noexcept
{
    return hex2bin(hex, bin, ignore.c_str(), std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with no ignored characters.
constexpr std::expected<std::span<std::byte>, errc> hex2bin(std::string_view hex, std::span<std::byte> bin, std::nothrow_t) noexcept
{
    return hex2bin(hex, bin, nullptr, std::nothrow);
}

/// @ingroup potassium_core
/// Decode hexadecimal into caller-owned storage.
/// @see The std::nothrow overload for buffer and parsing semantics.
/// @throws crypto_error If decoding fails.
constexpr std::span<std::byte> hex2bin(std::string_view hex, std::span<std::byte> bin, char const* ignore = nullptr, char const** hex_end = nullptr)
{
    auto result = hex2bin(hex, bin, ignore, hex_end, std::nothrow);
    if (!result) throw_error(result.error());
    return *result;
}

/// @ingroup potassium_core
/// Decode hexadecimal with a string of ignored characters.
/// @throws crypto_error If decoding fails.
constexpr std::span<std::byte> hex2bin(std::string_view hex, std::span<std::byte> bin, std::string const& ignore, char const** hex_end = nullptr)
{
    return hex2bin(hex, bin, ignore.c_str(), hex_end);
}

/// @ingroup potassium_core
/// Decode a null-terminated character array of hexadecimal digits into a fixed-size byte array at compile time.
/// An odd digit count or a character outside [0-9a-fA-F] is a compile-time error.
/// @pre The last element is the null terminator.
template <std::size_t N>
consteval std::array<std::byte, (N - 1) / 2> hex_bytes(char const (&hex)[N])
{
    static_assert((N - 1) % 2 == 0, "Hexadecimal text must contain an even number of digits");
    std::array<std::byte, (N - 1) / 2> bytes;
    hex2bin({hex, N - 1}, bytes);
    return bytes;
}

namespace literals
{
/// @ingroup potassium_core
/// Decode a hexadecimal string literal into a fixed-size byte array at compile time.
/// @see hex_bytes
template <detail::hex_literal Hex>
consteval auto operator""_hex_bytes()
{
    return hex_bytes(Hex.text);
}
}  // namespace literals
}  // namespace potassium

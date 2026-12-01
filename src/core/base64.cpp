// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

module;
#include <sodium.h>

export module potassium.core:base64;
import :crypto;
import std;

export namespace potassium
{
/// @ingroup potassium_core
/// Base64 alphabet and padding options.
/// @anchor potassium_base64_variant
enum class base64_variant : int
{
    /// Standard alphabet with '=' padding.
    original = sodium_base64_VARIANT_ORIGINAL,
    /// Standard alphabet without padding.
    original_no_padding = sodium_base64_VARIANT_ORIGINAL_NO_PADDING,
    /// URL-safe alphabet with '=' padding.
    urlsafe = sodium_base64_VARIANT_URLSAFE,
    /// URL-safe alphabet without padding.
    urlsafe_no_padding = sodium_base64_VARIANT_URLSAFE_NO_PADDING,
};
}  // namespace potassium

namespace potassium::detail
{
void bin2base64_runtime(std::span<std::byte const> bin, std::span<char> base64, base64_variant variant) noexcept;
std::expected<std::span<std::byte>, errc> base642bin_runtime(std::string_view base64, std::span<std::byte> bin, base64_variant variant, char const* ignore, char const** base64_end) noexcept;

constexpr bool base64_padded(base64_variant variant) noexcept
{
    switch (variant)
    {
    case base64_variant::original:
    case base64_variant::urlsafe:
        return true;
    case base64_variant::original_no_padding:
    case base64_variant::urlsafe_no_padding:
        return false;
    }
    std::abort();
}

constexpr std::string_view base64_alphabet(base64_variant variant) noexcept
{
    switch (variant)
    {
    case base64_variant::original:
    case base64_variant::original_no_padding:
        return "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    case base64_variant::urlsafe:
    case base64_variant::urlsafe_no_padding:
        return "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    }
    std::abort();
}

consteval void bin2base64_consteval(std::span<std::byte const> bin, std::span<char> base64, base64_variant variant) noexcept
{
    auto const alphabet = base64_alphabet(variant);
    unsigned int bits = 0;
    unsigned int pending = 0;
    auto out = base64.begin();
    for (auto byte : bin)
    {
        bits = (bits << 8) | std::to_integer<unsigned int>(byte);
        pending += 8;
        while (pending >= 6)
        {
            pending -= 6;
            *out++ = alphabet[(bits >> pending) & 63];
        }
    }
    if (pending != 0) *out++ = alphabet[(bits << (6 - pending)) & 63];
    auto const terminator = base64.end() - 1;
    std::fill(out, terminator, '=');
    *terminator = '\0';
}

consteval std::expected<std::span<std::byte>, errc> base642bin_consteval(std::string_view base64,
                                                                         std::span<std::byte> bin,
                                                                         base64_variant variant,
                                                                         char const* ignore,
                                                                         char const** base64_end) noexcept
{
    auto const alphabet = base64_alphabet(variant);
    auto const ignored = ignore ? std::string_view{ignore} : std::string_view{};
    std::size_t written = 0;
    unsigned int bits = 0;
    unsigned int pending = 0;
    bool valid = true;

    while (!base64.empty())
    {
        auto const digit = alphabet.find(base64.front());
        if (digit != std::string_view::npos)
        {
            bits = (bits << 6) | static_cast<unsigned int>(digit);
            pending += 6;
            if (pending >= 8)
            {
                if (written == bin.size())
                {
                    valid = false;
                    break;
                }
                pending -= 8;
                bin[written++] = static_cast<std::byte>((bits >> pending) & 255);
            }
        }
        else if (!ignored.contains(base64.front()))
            break;
        base64.remove_prefix(1);
    }

    // A final quantum can have two or four unused bits, and those bits must be zero.
    valid = valid && pending <= 4 && (bits & ((1u << pending) - 1)) == 0;
    if (valid && base64_padded(variant))
    {
        auto padding = pending / 2;
        while (padding != 0 && !base64.empty())
        {
            if (base64.front() == '=')
                --padding;
            else if (!ignored.contains(base64.front()))
                break;
            base64.remove_prefix(1);
        }
        valid = padding == 0;
    }
    if (valid)
    {
        while (!base64.empty() && ignored.contains(base64.front())) base64.remove_prefix(1);
    }

    if (base64_end) *base64_end = base64.data();
    if (!valid || (!base64_end && !base64.empty())) return std::unexpected(errc::crypto_failed);
    return bin.first(written);
}

/// @cond INTERNAL
template <std::size_t N>
struct base64_literal
{
    char text[N];
    static constexpr std::size_t size = N - 1;

    consteval base64_literal(char const (&literal)[N]) noexcept { std::ranges::copy(literal, text); }
};

/// @endcond
}  // namespace potassium::detail

export namespace potassium
{
/// @ingroup potassium_core
/// Size of the encoded text including its null terminator.
/// @anchor potassium_base64_encoded_size
/// @pre The result fits in std::size_t.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
constexpr std::size_t base64_encoded_size(std::size_t bin_size, base64_variant variant = base64_variant::original) noexcept
{
    auto const remainder = bin_size % 3;
    auto const padded = detail::base64_padded(variant);
    auto const tail = remainder == 0 ? 0 : (padded ? 4 : remainder + 1);
    if (bin_size / 3 > (std::numeric_limits<std::size_t>::max() - tail - 1) / 4) std::abort();
    return bin_size / 3 * 4 + tail + 1;
}

/// @ingroup potassium_core
/// Encode bytes as Base64 followed by a null terminator.
/// @pre The destination holds at least the number of characters returned by @ref potassium_base64_encoded_size "base64_encoded_size" and does not overlap the input.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
/// @return A view of the encoded characters excluding the terminator.
constexpr std::string_view bin2base64(std::span<std::byte const> bin, std::span<char> base64, base64_variant variant = base64_variant::original) noexcept
{
    auto const size = base64_encoded_size(bin.size(), variant);
    if (base64.size() < size) std::abort();
    auto const out = base64.first(size);
    if consteval
    {
        detail::bin2base64_consteval(bin, out, variant);
    }
    else
    {
        detail::bin2base64_runtime(bin, out, variant);
    }
    return {out.data(), size - 1};
}

/// @ingroup potassium_core
/// Decode Base64 into caller-owned storage.
/// @param base64 Encoded input.
/// @param[out] bin Destination for decoded bytes.
/// @param variant Alphabet and padding mode.
/// @param ignore Null or a null-terminated set of nonalphabet characters to skip.
/// An embedded null in the input is never skipped.
/// @param[out] base64_end Optional stopping position, also set on failure.
/// Pass null to require the entire input to be consumed.
/// @pre The destination does not overlap the input or the ignore string.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
/// @return A span of the bytes written, or errc::crypto_failed on invalid encoding, insufficient space,
/// or unconsumed input when base64_end is null. Failure may leave a decoded prefix in the destination.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64,
                                                               std::span<std::byte> bin,
                                                               base64_variant variant,
                                                               char const* ignore,
                                                               char const** base64_end,
                                                               std::nothrow_t) noexcept
{
    if consteval
    {
        return detail::base642bin_consteval(base64, bin, variant, ignore, base64_end);
    }
    else
    {
        return detail::base642bin_runtime(base64, bin, variant, ignore, base64_end);
    }
}

/// @ingroup potassium_core
/// Decode Base64 with the standard padded alphabet.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, char const* ignore, char const** base64_end, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, base64_variant::original, ignore, base64_end, std::nothrow);
}

/// @ingroup potassium_core
/// Decode Base64 with a string of ignored characters.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64,
                                                               std::span<std::byte> bin,
                                                               base64_variant variant,
                                                               std::string const& ignore,
                                                               char const** base64_end,
                                                               std::nothrow_t) noexcept
{
    return base642bin(base64, bin, variant, ignore.c_str(), base64_end, std::nothrow);
}

/// @ingroup potassium_core
/// Decode Base64 with a string of ignored characters using the standard padded alphabet.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, std::string const& ignore, char const** base64_end, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, ignore.c_str(), base64_end, std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with the selected variant and optional ignored characters.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, base64_variant variant, char const* ignore, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, variant, ignore, nullptr, std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with the selected variant and a string of ignored characters.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, base64_variant variant, std::string const& ignore, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, variant, ignore.c_str(), std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with the standard padded alphabet and optional ignored characters.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, char const* ignore, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, ignore, nullptr, std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with the standard padded alphabet and a string of ignored characters.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, std::string const& ignore, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, ignore.c_str(), std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with the selected variant and no ignored characters.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, base64_variant variant, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, variant, nullptr, nullptr, std::nothrow);
}

/// @ingroup potassium_core
/// Decode the entire input with the standard padded alphabet and no ignored characters.
constexpr std::expected<std::span<std::byte>, errc> base642bin(std::string_view base64, std::span<std::byte> bin, std::nothrow_t) noexcept
{
    return base642bin(base64, bin, base64_variant::original, std::nothrow);
}

/// @ingroup potassium_core
/// Decode Base64 into caller-owned storage with the selected variant.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
/// @see The std::nothrow overload for buffer and parsing semantics.
/// @throws crypto_error If decoding fails.
constexpr std::span<std::byte> base642bin(std::string_view base64, std::span<std::byte> bin, base64_variant variant, char const* ignore = nullptr, char const** base64_end = nullptr)
{
    auto result = base642bin(base64, bin, variant, ignore, base64_end, std::nothrow);
    if (!result) throw_error(result.error());
    return *result;
}

/// @ingroup potassium_core
/// Decode Base64 into caller-owned storage with the standard padded alphabet.
/// @throws crypto_error If decoding fails.
constexpr std::span<std::byte> base642bin(std::string_view base64, std::span<std::byte> bin, char const* ignore = nullptr, char const** base64_end = nullptr)
{
    return base642bin(base64, bin, base64_variant::original, ignore, base64_end);
}

/// @ingroup potassium_core
/// Decode Base64 with a string of ignored characters and the selected variant.
/// @pre @p variant is a named @ref potassium_base64_variant "base64_variant" value.
/// @throws crypto_error If decoding fails.
constexpr std::span<std::byte> base642bin(std::string_view base64, std::span<std::byte> bin, base64_variant variant, std::string const& ignore, char const** base64_end = nullptr)
{
    return base642bin(base64, bin, variant, ignore.c_str(), base64_end);
}

/// @ingroup potassium_core
/// Decode Base64 with a string of ignored characters and the standard padded alphabet.
/// @throws crypto_error If decoding fails.
constexpr std::span<std::byte> base642bin(std::string_view base64, std::span<std::byte> bin, std::string const& ignore, char const** base64_end = nullptr)
{
    return base642bin(base64, bin, ignore.c_str(), base64_end);
}

/// @ingroup potassium_core
/// Decode a Base64 string literal into a fixed-size byte array at compile time.
/// Invalid input for the selected variant is a compile-time error.
/// @pre @p Base64 ends with a null terminator.
/// @pre @p Variant is a named @ref potassium_base64_variant "base64_variant" value.
template <detail::base64_literal Base64, base64_variant Variant = base64_variant::original>
consteval auto base64_bytes()
{
    static_assert(Base64.text[Base64.size] == '\0', "Base64 text must end with a null terminator");

    constexpr auto decode = []
    {
        std::array<std::byte, Base64.size / 4 * 3 + Base64.size % 4 * 3 / 4> bytes{};
        auto const decoded = base642bin({Base64.text, Base64.size}, bytes, Variant);
        return std::pair{bytes, decoded.size()};
    }();
    std::array<std::byte, decode.second> bytes;
    std::ranges::copy_n(decode.first.begin(), decode.second, bytes.begin());
    return bytes;
}

namespace literals
{
/// @ingroup potassium_core
/// Decode a Base64 string literal with the standard padded alphabet at compile time.
/// @see base64_bytes
template <detail::base64_literal Base64>
consteval auto operator""_base64_bytes()
{
    return base64_bytes<Base64>();
}

/// @ingroup potassium_core
/// Decode a URL-safe Base64 string literal, with optional '=' padding, at compile time.
/// @see base64_bytes
template <detail::base64_literal Base64>
consteval auto operator""_base64url_bytes()
{
    constexpr auto variant = Base64.size != 0 && Base64.text[Base64.size - 1] == '=' ? base64_variant::urlsafe : base64_variant::urlsafe_no_padding;
    return base64_bytes<Base64, variant>();
}
}  // namespace literals
}  // namespace potassium

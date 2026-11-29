// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.contrib.noise:patterns;

import std;

export namespace potassium::contrib::noise
{
/// @defgroup potassium_noise_patterns Handshake patterns
/// @ingroup potassium_noise
/// @brief Select a built-in pattern or define a custom one.
/// @details Built-in one-way patterns are `n`, `k`, and `x`.
/// Built-in interactive patterns are `nn`, `nk`, `nx`, `kn`, `kk`, `kx`, `xn`, `xk`, `xx`, `in`, `ik`, and `ix`.
/// The initiator sends the first handshake message and the sender alternates.
/// Choose the pattern based on which public keys are already known and which party must prove possession of a static key.
/// Each built-in tag already has a @ref pattern_traits specialization.
/// @{

/// Send the sender's ephemeral public key.
struct e;
/// Send the sender's static public key.
struct s;
/// Mix DH between both ephemeral keys.
struct ee;
/// Mix DH between the initiator's ephemeral key and responder's static key.
struct es;
/// Mix DH between the initiator's static key and responder's ephemeral key.
struct se;
/// Mix DH between both static keys.
struct ss;

/// Public keys shared out of band by one role, in transcript order.
template <typename... Tokens>
struct pre_message
{
};

/// Explicit tokens of one handshake message, followed by an implicit payload.
template <typename... Tokens>
struct message
{
};

/// Specialize for a custom pattern tag with a @ref pattern_definition alias named `definition`.
template <typename Pattern>
struct pattern_traits;

/// Token encoding in a compiled pattern.
enum class pattern_token
{
    e,
    s,
    ee,
    es,
    se,
    ss,
};

/// @}

/// @cond INTERNAL
struct n;
struct k;
struct x;
struct nn;
struct nk;
struct nx;
struct kn;
struct kk;
struct kx;
struct xn;
struct xk;
struct xx;
struct in;
struct ik;
struct ix;
/// @endcond
}  // namespace potassium::contrib::noise

/// @cond INTERNAL
namespace potassium::contrib::noise::detail
{
template <std::size_t Size>
struct pattern_name
{
    char value[Size];

    consteval pattern_name(char const (&name)[Size]) { std::ranges::copy(name, value); }

    constexpr std::string_view view() const { return {value, Size - 1}; }
};

struct pattern_message
{
    std::array<pattern_token, 6> tokens{};
    std::size_t size = 0;
    bool valid = false;

    constexpr auto begin() const noexcept { return tokens.begin(); }

    constexpr auto end() const noexcept { return tokens.begin() + size; }
};

template <typename Token>
consteval std::optional<pattern_token> token_value()
{
    using enum pattern_token;
    if constexpr (std::same_as<Token, noise::e>) return e;
    if constexpr (std::same_as<Token, noise::s>) return s;
    if constexpr (std::same_as<Token, noise::ee>) return ee;
    if constexpr (std::same_as<Token, noise::es>) return es;
    if constexpr (std::same_as<Token, noise::se>) return se;
    if constexpr (std::same_as<Token, noise::ss>) return ss;
    return std::nullopt;
}

template <typename... Tokens>
consteval pattern_message compile_message()
{
    pattern_message result;
    if (sizeof...(Tokens) > result.tokens.size()) return result;

    for (auto token : std::array<std::optional<pattern_token>, sizeof...(Tokens)>{token_value<Tokens>()...})
    {
        if (!token) return result;
        result.tokens[result.size++] = *token;
    }
    result.valid = true;
    return result;
}

template <typename List>
constexpr pattern_message pre_message_data{};

template <typename... Tokens>
constexpr pattern_message pre_message_data<pre_message<Tokens...>> = compile_message<Tokens...>();

template <typename List>
constexpr pattern_message message_data{};

template <typename... Tokens>
constexpr pattern_message message_data<message<Tokens...>> = compile_message<Tokens...>();

struct role_requirements
{
    bool local_static = false;
    bool local_ephemeral = false;
    bool remote_static = false;
    bool remote_ephemeral = false;
};

enum class pattern_error
{
    none,
    invalid_name,
    reserved_name,
    invalid_pre_message,
    missing_messages,
    invalid_message,
    repeated_public_key,
    repeated_dh,
    unavailable_dh_key,
    unsafe_encryption,
    missing_dh,
};

struct pattern_diagnostic
{
    pattern_error error = pattern_error::none;
    std::size_t role = 0;
    std::size_t message = 0;
    std::size_t token = 0;
};

template <std::size_t MessageCount>
struct compiled_pattern
{
    std::array<pattern_message, 2> pre_messages;
    std::array<pattern_message, MessageCount> messages;
    std::array<role_requirements, 2> roles{};
    bool one_way = MessageCount == 1;
    pattern_diagnostic diagnostic{};
};

constexpr bool valid_pattern_name(std::string_view name)
{
    return !name.empty() && std::ranges::all_of(name, [](char ch) { return ('A' <= ch && ch <= 'Z') || ('0' <= ch && ch <= '9'); });
}

constexpr bool valid_pre_message(pattern_message const& pre)
{
    using enum pattern_token;
    if (!pre.valid || pre.size > 2) return false;
    if (pre.size == 2) return pre.tokens[0] == e && pre.tokens[1] == s;
    return pre.size == 0 || pre.tokens[0] == e || pre.tokens[0] == s;
}

struct known_keys
{
    bool ephemeral = false;
    bool static_key = false;
};

struct pattern_walk
{
    std::array<known_keys, 2> keys{};
    std::array<bool, 6> seen_dh{};
    bool keyed = false;

    constexpr bool has_dh(pattern_token token) const { return seen_dh[std::to_underlying(token)]; }

    constexpr bool safe_to_encrypt(std::size_t role) const
    {
        using enum pattern_token;
        if (!keyed) return true;
        if (!keys[role].ephemeral) return false;
        if (role == 0) return (!has_dh(se) || has_dh(ee)) && (!has_dh(ss) || has_dh(es));
        return (!has_dh(es) || has_dh(ee)) && (!has_dh(ss) || has_dh(se));
    }

    constexpr bool& key(std::size_t role, bool ephemeral) { return ephemeral ? keys[role].ephemeral : keys[role].static_key; }

    constexpr pattern_error apply(std::size_t role, pattern_token token)
    {
        using enum pattern_token;
        using enum pattern_error;
        if (token == e || token == s)
        {
            if (token == s && !safe_to_encrypt(role)) return unsafe_encryption;
            if (std::exchange(key(role, token == e), true)) return repeated_public_key;
            return none;
        }

        if (has_dh(token)) return repeated_dh;
        if (!key(0, token == ee || token == es) || !key(1, token == ee || token == se)) return unavailable_dh_key;
        seen_dh[std::to_underlying(token)] = true;
        keyed = true;
        return none;
    }
};

template <std::size_t Count>
constexpr pattern_diagnostic validate(compiled_pattern<Count>& compiled)
{
    using enum pattern_error;
    if (compiled.messages.empty()) return {missing_messages};

    pattern_walk walk;
    for (std::size_t role = 0; role < compiled.pre_messages.size(); ++role)
    {
        auto const& pre = compiled.pre_messages[role];
        if (!valid_pre_message(pre)) return {invalid_pre_message, role};
        for (auto token : pre) walk.key(role, token == pattern_token::e) = true;
    }
    auto const pre_keys = walk.keys;

    for (std::size_t index = 0; index < compiled.messages.size(); ++index)
    {
        auto const& next = compiled.messages[index];
        auto const role = index % 2;
        if (!next.valid) return {invalid_message, role, index};
        for (std::size_t offset = 0; offset < next.size; ++offset)
        {
            auto const result = walk.apply(role, next.tokens[offset]);
            if (result != none) return {result, role, index, offset};
        }
        if (!walk.safe_to_encrypt(role)) return {unsafe_encryption, role, index, next.size};
    }

    if (!walk.keyed) return {missing_dh};
    for (std::size_t role = 0; role < compiled.roles.size(); ++role)
    {
        if ((role == 0 || !compiled.one_way) && !walk.safe_to_encrypt(role)) return {unsafe_encryption, role, Count};
        compiled.roles[role] = {walk.keys[role].static_key, pre_keys[role].ephemeral, pre_keys[1 - role].static_key, pre_keys[1 - role].ephemeral};
    }
    return {};
}
}  // namespace potassium::contrib::noise::detail

/// @endcond

export namespace potassium::contrib::noise
{
/// Compile-time definition for a custom Noise pattern.
/// @ingroup potassium_noise_patterns
/// @tparam Name Unique, nonempty uppercase ASCII alphanumeric wire name.
/// @tparam Initiator Initiator pre-message, including an empty pre-message if none.
/// @tparam Responder Responder pre-message, including an empty pre-message if none.
/// @tparam Messages One or more alternating handshake messages in wire order.
template <detail::pattern_name Name, typename Initiator, typename Responder, typename... Messages>
struct pattern_definition
{
    /// Wire name without a terminating NUL.
    static constexpr auto name = Name.view();

    /// Compiled tokens, role key requirements, and validation result.
    static constexpr auto description = []
    {
        detail::compiled_pattern<sizeof...(Messages)> result{
                {detail::pre_message_data<Initiator>, detail::pre_message_data<Responder>},
                {detail::message_data<Messages>...},
        };
        result.diagnostic = detail::valid_pattern_name(name) ? detail::validate(result) : detail::pattern_diagnostic{detail::pattern_error::invalid_name};
        return result;
    }();
};

/// @cond INTERNAL
template <>
struct pattern_traits<n>
{
    using definition = pattern_definition<"N", pre_message<>, pre_message<s>, message<e, es>>;
};

template <>
struct pattern_traits<k>
{
    using definition = pattern_definition<"K", pre_message<s>, pre_message<s>, message<e, es, ss>>;
};

template <>
struct pattern_traits<x>
{
    using definition = pattern_definition<"X", pre_message<>, pre_message<s>, message<e, es, s, ss>>;
};

template <>
struct pattern_traits<nn>
{
    using definition = pattern_definition<"NN", pre_message<>, pre_message<>, message<e>, message<e, ee>>;
};

template <>
struct pattern_traits<nk>
{
    using definition = pattern_definition<"NK", pre_message<>, pre_message<s>, message<e, es>, message<e, ee>>;
};

template <>
struct pattern_traits<nx>
{
    using definition = pattern_definition<"NX", pre_message<>, pre_message<>, message<e>, message<e, ee, s, es>>;
};

template <>
struct pattern_traits<kn>
{
    using definition = pattern_definition<"KN", pre_message<s>, pre_message<>, message<e>, message<e, ee, se>>;
};

template <>
struct pattern_traits<kk>
{
    using definition = pattern_definition<"KK", pre_message<s>, pre_message<s>, message<e, es, ss>, message<e, ee, se>>;
};

template <>
struct pattern_traits<kx>
{
    using definition = pattern_definition<"KX", pre_message<s>, pre_message<>, message<e>, message<e, ee, se, s, es>>;
};

template <>
struct pattern_traits<xn>
{
    using definition = pattern_definition<"XN", pre_message<>, pre_message<>, message<e>, message<e, ee>, message<s, se>>;
};

template <>
struct pattern_traits<xk>
{
    using definition = pattern_definition<"XK", pre_message<>, pre_message<s>, message<e, es>, message<e, ee>, message<s, se>>;
};

template <>
struct pattern_traits<xx>
{
    using definition = pattern_definition<"XX", pre_message<>, pre_message<>, message<e>, message<e, ee, s, es>, message<s, se>>;
};

template <>
struct pattern_traits<in>
{
    using definition = pattern_definition<"IN", pre_message<>, pre_message<>, message<e, s>, message<e, ee, se>>;
};

template <>
struct pattern_traits<ik>
{
    using definition = pattern_definition<"IK", pre_message<>, pre_message<s>, message<e, es, s, ss>, message<e, ee, se>>;
};

template <>
struct pattern_traits<ix>
{
    using definition = pattern_definition<"IX", pre_message<>, pre_message<>, message<e, s>, message<e, ee, se, s, es>>;
};

/// @endcond
}  // namespace potassium::contrib::noise

/// @cond INTERNAL
namespace potassium::contrib::noise::detail
{
template <typename Definition>
constexpr bool is_pattern_definition = false;

template <pattern_name Name, typename Initiator, typename Responder, typename... Messages>
constexpr bool is_pattern_definition<pattern_definition<Name, Initiator, Responder, Messages...>> = true;

// Revision 34, sections 7.4, 7.5 and 18.1.
constexpr auto standard_pattern_names = std::to_array<std::string_view>({
        "N",
        "K",
        "X",
        "NN",
        "NK",
        "NX",
        "KN",
        "KK",
        "KX",
        "XN",
        "XK",
        "XX",
        "IN",
        "IK",
        "IX",
        "NK1",
        "NX1",
        "X1N",
        "X1K",
        "XK1",
        "X1K1",
        "X1X",
        "XX1",
        "X1X1",
        "K1N",
        "K1K",
        "KK1",
        "K1K1",
        "K1X",
        "KX1",
        "K1X1",
        "I1N",
        "I1K",
        "IK1",
        "I1K1",
        "I1X",
        "IX1",
        "I1X1",
});

template <typename Pattern>
constexpr bool built_in_pattern = std::same_as<Pattern, n> || std::same_as<Pattern, k> || std::same_as<Pattern, x> || std::same_as<Pattern, nn> || std::same_as<Pattern, nk> ||
                                  std::same_as<Pattern, nx> || std::same_as<Pattern, kn> || std::same_as<Pattern, kk> || std::same_as<Pattern, kx> || std::same_as<Pattern, xn> ||
                                  std::same_as<Pattern, xk> || std::same_as<Pattern, xx> || std::same_as<Pattern, in> || std::same_as<Pattern, ik> || std::same_as<Pattern, ix>;

template <typename Pattern>
consteval pattern_diagnostic diagnose_pattern()
{
    using definition = pattern_traits<Pattern>::definition;
    auto const diagnostic = definition::description.diagnostic;
    if (diagnostic.error == pattern_error::none && !built_in_pattern<Pattern> && std::ranges::contains(standard_pattern_names, definition::name)) return {pattern_error::reserved_name};
    return diagnostic;
}

template <pattern_diagnostic Diagnostic>
concept valid_pattern_diagnostic = Diagnostic.error == pattern_error::none;
}  // namespace potassium::contrib::noise::detail

/// @endcond

export namespace potassium::contrib::noise
{
/// A registered Noise pattern with a valid transcript and an available wire name.
/// @ingroup potassium_noise_patterns
template <typename Pattern>
concept valid_pattern = requires { typename pattern_traits<Pattern>::definition; } && detail::is_pattern_definition<typename pattern_traits<Pattern>::definition> &&
                        detail::valid_pattern_diagnostic<detail::diagnose_pattern<Pattern>()>;
}  // namespace potassium::contrib::noise

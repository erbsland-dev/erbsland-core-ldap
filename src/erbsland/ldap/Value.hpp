// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "impl/Codec_fwd.hpp"

#include <erbsland/ByteBlock.hpp>
#include <erbsland/String.hpp>

#include <cstdint>
#include <optional>

namespace erbsland::ldap {

/// An owning snapshot of one LDAP attribute value.
/// @tested{WireTest}
class Value final {
    friend class impl::Codec;

public:
    // defaults
    Value() = default;

public: // accessors
    /// Test for an absent value.
    [[nodiscard]] auto isNull() const -> bool { return !_text.has_value(); }
    /// Get the raw bytes. An absent value returns an empty block.
    [[nodiscard]] auto raw() const -> mem::ByteBlock;
    /// Get the exact payload as a Core string, preserving malformed UTF-8.
    /// @return The text, or no value if absent.
    [[nodiscard]] auto toString() const -> std::optional<text::String>;
    /// Get the exact payload as a Core string, preserving malformed UTF-8.
    /// @return The decoded text.
    /// @throws err::ParseError If absent.
    [[nodiscard]] auto toStringOrThrow() const -> text::String;
    /// Parse a complete LDAP decimal integer.
    /// @return The integer or no value if absent, malformed or out of range.
    [[nodiscard]] auto toInteger() const -> std::optional<std::int64_t>;
    /// Parse a complete LDAP decimal integer.
    /// @return The signed 64-bit integer.
    /// @throws err::ParseError If absent, malformed or out of range.
    [[nodiscard]] auto toIntegerOrThrow() const -> std::int64_t;
    /// Test for the exact LDAP boolean spellings.
    /// @return The boolean or no value if absent or malformed.
    [[nodiscard]] auto toBoolean() const -> std::optional<bool>;
    /// Parse an LDAP boolean.
    /// @return The boolean value.
    /// @throws err::ParseError If absent or malformed.
    [[nodiscard]] auto toBooleanOrThrow() const -> bool;

private:
    /// Create a present value.
    /// @param text The exact LDAP payload, which can be empty.
    explicit Value(text::String text);

private:
    std::optional<text::String> _text; ///< Engaged for a present value, even if empty.
};

}

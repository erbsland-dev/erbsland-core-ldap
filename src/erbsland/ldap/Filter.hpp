// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <erbsland/ByteBlock.hpp>
#include <erbsland/String.hpp>

#include <optional>

namespace erbsland::ldap {

/// A validated LDAP search filter retaining its original spelling.
/// @tested{SyntaxTest}
class Filter final {
public: // conversion
    /// Get the original LDAP filter text.
    [[nodiscard]] auto toString() const -> text::String { return _text; }

public: // factories
    /// Parse a complete LDAP filter.
    /// @param text The filter expression.
    /// @return The parsed filter or no value for invalid syntax.
    [[nodiscard]] static auto fromString(const text::String &text) -> std::optional<Filter>;
    /// Parse a complete filter or report a syntax error.
    /// @param text The filter expression.
    /// @return The parsed filter.
    /// @throws err::ParseError If the filter is malformed.
    [[nodiscard]] static auto fromStringOrThrow(const text::String &text) -> Filter;
    /// Build a presence filter.
    /// @param attribute The attribute description.
    /// @return The filter.
    /// @throws err::ParseError If the description is malformed.
    [[nodiscard]] static auto present(const text::String &attribute) -> Filter;
    /// Build a text equality filter.
    /// @param attribute The attribute description.
    /// @param value The literal assertion value.
    /// @return The filter.
    /// @throws err::ParseError If the description or text is malformed.
    [[nodiscard]] static auto equal(const text::String &attribute, const text::String &value) -> Filter;
    /// Build a binary equality filter.
    /// @param attribute The attribute description.
    /// @param value The literal assertion bytes.
    /// @return The filter.
    /// @throws err::ParseError If the description is malformed.
    [[nodiscard]] static auto equal(const text::String &attribute, const mem::ByteBlock &value) -> Filter;

private:
    /// Retain an already validated filter expression.
    /// @param value The original expression.
    explicit Filter(text::String value);

private:
    text::String _text; ///< Validated filter text.
};

}

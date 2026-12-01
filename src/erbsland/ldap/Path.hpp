// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <erbsland/ByteIndex.hpp>
#include <erbsland/String.hpp>

#include <optional>

namespace erbsland::ldap {

/// A validated LDAP distinguished name retaining its original spelling.
/// @tested{SyntaxTest}
class Path final {
public:
    // defaults
    Path() = default;

public: // accessors
    /// Test whether the name represents the root DSE.
    [[nodiscard]] auto isRoot() const -> bool { return _text.isEmpty(); }
    /// Remove the leftmost relative distinguished name.
    /// @return The parent or no value at the root.
    [[nodiscard]] auto parent() const -> std::optional<Path>;
    /// Prepend a single-valued relative distinguished name.
    /// @param attributeType The attribute type descriptor or numeric OID.
    /// @param value The literal text to escape.
    /// @return The new distinguished name.
    /// @throws err::ParseError If the type or text is invalid.
    [[nodiscard]] auto child(const text::String &attributeType, const text::String &value) const -> Path;
    /// Get this name in LDAP text form.
    [[nodiscard]] auto toString() const -> text::String { return _text; }

public: // factories
    /// Parse a complete distinguished name.
    /// @param text The complete DN in LDAP text form.
    /// @return The parsed path or no value for invalid syntax.
    [[nodiscard]] static auto fromString(const text::String &text) -> std::optional<Path>;
    /// Parse a complete distinguished name or report a syntax error.
    /// @param text The complete DN in LDAP text form.
    /// @return The parsed path.
    /// @throws err::ParseError If the DN is malformed.
    [[nodiscard]] static auto fromStringOrThrow(const text::String &text) -> Path;

private:
    /// Retain a validated distinguished name and its first RDN boundary.
    /// @param value The complete DN.
    /// @param parentStart The parent offset or the end of a single RDN.
    explicit Path(text::String value, unit::ByteIndex parentStart);

private:
    text::String _text;           ///< Original DN text.
    unit::ByteIndex _parentStart; ///< Byte offset of the second RDN or end of the DN.
};

}

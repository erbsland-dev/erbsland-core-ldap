// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <erbsland/Byte.hpp>
#include <erbsland/String.hpp>
#include <erbsland/StringEditor.hpp>
#include <erbsland/StringList.hpp>

namespace erbsland::ldap::impl {

/// Test for an LDAP numeric object identifier.
/// @tested{SyntaxTest WireTest}
[[nodiscard]] auto isNumericOid(const text::String &value) -> bool;
/// Test for a descriptor or numeric object identifier.
/// @tested{SyntaxTest}
[[nodiscard]] auto isIdentifier(const text::String &value) -> bool;
/// Test for a standard attribute description or a returned AD range.
/// @tested{SyntaxTest WireTest}
[[nodiscard]] auto isAttribute(const text::String &value, bool allowRange = false) -> bool;
/// Validate the attribute description supplied to a filter builder.
/// @throws err::ParseError If the attribute description is invalid.
/// @tested{SyntaxTest}
void requireFilterAttribute(const text::String &attribute);
/// Validate a requested attribute selection.
/// @tested{OptionsTest}
void validateSelectors(const text::StringList &attributes);
/// Normalize ASCII case and option order for attribute lookup.
/// @tested{WireTest}
[[nodiscard]] auto attributeKey(const text::String &value) -> text::String;
/// Append an LDAP filter escape for one octet, using lowercase hexadecimal digits.
/// @tested{SyntaxTest}
void appendHexEscape(text::StringEditor &result, mem::Byte byte);

}

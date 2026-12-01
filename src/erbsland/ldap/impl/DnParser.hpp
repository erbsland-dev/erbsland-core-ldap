// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <erbsland/ByteIndex.hpp>
#include <erbsland/String.hpp>

namespace erbsland::ldap::impl {

/// Validate a DN and locate the start of its parent.
/// @param value The complete DN string.
/// @return The byte index of the parent or the end of a single RDN.
/// @throws err::ParseError If the DN is invalid.
/// @tested{SyntaxTest}
[[nodiscard]] auto parseDn(const text::String &value) -> unit::ByteIndex;

}

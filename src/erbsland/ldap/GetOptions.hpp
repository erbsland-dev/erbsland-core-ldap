// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Path.hpp"

#include <erbsland/StringList.hpp>

namespace erbsland::ldap {

/// Describe a base-scope read of a directory object.
/// @tested{OptionsTest}
class GetOptions final {
public:
    /// Create options for the given entry.
    /// @param path The entry DN.
    explicit GetOptions(Path path);

public: // accessors
    /// Get the entry DN.
    [[nodiscard]] auto path() const -> Path { return _path; }
    /// Get the requested attributes.
    [[nodiscard]] auto attributes() const -> text::StringList { return _attributes; }
    /// Set the requested attributes. An empty list requests all user attributes.
    /// @throws err::ParseError If an attribute selector is malformed.
    auto setAttributes(text::StringList attributes) -> GetOptions &;

private:
    Path _path;                   ///< Entry DN.
    text::StringList _attributes; ///< Attribute selectors.
};

}

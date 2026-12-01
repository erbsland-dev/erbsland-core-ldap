// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "ConnectionOptions.hpp"

#include <erbsland/conf/Value.hpp>

namespace erbsland::ldap {

/// Read LDAP connection options from an ELCL section.
/// @tested{OptionsTest}
class ConnectionOptionsParser final {
public:
    /// Retain the section to parse.
    /// @param section The non-null configuration section.
    explicit ConnectionOptionsParser(conf::ConstValuePtr section);

public: // parsing
    /// Parse and validate the connection section.
    /// @return The configured LDAP connection options.
    /// @throws conf::ConfError If the section or a field is invalid.
    [[nodiscard]] auto parse() const -> ConnectionOptions;

private:
    conf::ConstValuePtr _section; ///< Configuration section.
};

}

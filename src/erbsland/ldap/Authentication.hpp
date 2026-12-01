// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

namespace erbsland::ldap {

/// Select the LDAP authentication mechanism.
enum class Authentication : uint8_t {
    None,   ///< Initial anonymous state.
    Simple, ///< LDAPv3 simple bind.
};

}

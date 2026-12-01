// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

namespace erbsland::ldap {

/// Select the LDAP transport.
enum class Transport : uint8_t {
    Tls, ///< Implicit TLS.
    Tcp, ///< Plain TCP.
};

}

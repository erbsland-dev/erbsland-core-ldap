// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

namespace erbsland::ldap {

/// Classify an asynchronous LDAP failure.
enum class ErrorKind : uint8_t {
    Network,       ///< Connection, TLS, or unexpected transport failure.
    Ldap,          ///< An error result reported by the directory.
    Protocol,      ///< An invalid LDAP message or sequence or a codec limit.
    SessionClosed, ///< A request interrupted by a local close.
};

}

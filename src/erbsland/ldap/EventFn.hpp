// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <functional>

namespace erbsland::ldap {

/// Handle an LDAP event without a payload.
using EventFn = std::function<void()>;

}

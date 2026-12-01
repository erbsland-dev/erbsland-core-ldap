// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Error.hpp"

#include <functional>

namespace erbsland::ldap {

/// Handle a failure of the session.
using SessionErrorFn = std::function<void(const Error &)>;

}

// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Error.hpp"
#include "ReadResultPtr.hpp"

#include <functional>

namespace erbsland::ldap {

/// Handle a failed read and its partial result.
using RequestErrorFn = std::function<void(const Error &, ReadResultPtr)>;

}

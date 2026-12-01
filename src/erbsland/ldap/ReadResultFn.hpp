// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "ReadResultPtr.hpp"

#include <functional>

namespace erbsland::ldap {

/// Handle a successful read.
using ReadResultFn = std::function<void(ReadResultPtr)>;

}

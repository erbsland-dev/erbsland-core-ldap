// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "ReadResult_fwd.hpp"

#include <memory>

namespace erbsland::ldap {

/// Shared ownership of an immutable read result.
using ReadResultPtr = std::shared_ptr<const ReadResult>;

}

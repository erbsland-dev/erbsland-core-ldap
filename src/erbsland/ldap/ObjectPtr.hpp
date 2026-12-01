// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Object_fwd.hpp"

#include <memory>

namespace erbsland::ldap {

/// Shared ownership of an immutable directory object.
using ObjectPtr = std::shared_ptr<const Object>;

}

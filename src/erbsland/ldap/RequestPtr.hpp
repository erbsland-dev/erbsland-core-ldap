// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Request_fwd.hpp"

#include <memory>

namespace erbsland::ldap {

/// Shared ownership of an LDAP request.
using RequestPtr = std::shared_ptr<Request>;

}

// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "SessionState.hpp"

#include <limits>
#include <utility>

namespace erbsland::ldap::impl {

SessionState::SessionState(ConnectionOptions options) : options{std::move(options)} {
}

auto SessionState::allocateId() -> std::int32_t {
    if (nextId > std::numeric_limits<std::int32_t>::max()) {
        nextId = 1;
    }
    while (pending.contains(static_cast<std::int32_t>(nextId))) {
        if (++nextId > std::numeric_limits<std::int32_t>::max()) {
            nextId = 1;
        }
    }
    return static_cast<std::int32_t>(nextId++);
}

}

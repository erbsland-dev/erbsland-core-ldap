// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

namespace erbsland::ldap {

/// Select the part of the directory to search.
enum class SearchScope : uint8_t {
    Base,     ///< The base entry.
    OneLevel, ///< Immediate children of the base.
    Subtree,  ///< The base and all descendants.
};

}

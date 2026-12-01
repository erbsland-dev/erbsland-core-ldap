// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "GetOptions.hpp"

#include "impl/Syntax.hpp"

namespace erbsland::ldap {

GetOptions::GetOptions(Path path) : _path{std::move(path)} {
}

auto GetOptions::setAttributes(text::StringList attributes) -> GetOptions & {
    impl::validateSelectors(attributes);
    _attributes = std::move(attributes);
    return *this;
}

}

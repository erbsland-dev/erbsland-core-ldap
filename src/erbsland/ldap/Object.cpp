// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Object.hpp"

#include "impl/Syntax.hpp"

namespace erbsland::ldap {

using text::String;
using text::StringList;
using text::StringMap;

Object::Object(Path path, StringList names, StringMap<Attribute> attributes, PrivateTag) :
    _path{std::move(path)}, _names{std::move(names)}, _attributes{std::move(attributes)} {
}

auto Object::hasAttribute(const String &name) const -> bool {
    return _attributes.contains(impl::attributeKey(name));
}

auto Object::attribute(const String &name) const -> Attribute {
    return _attributes.get(impl::attributeKey(name)).value_or(Attribute{});
}

}

// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "ReadResult.hpp"

namespace erbsland::ldap {

ReadResult::ReadResult(util::List<ObjectPtr> objects, util::List<text::StringList> references, PrivateTag) :
    _objects{std::move(objects)}, _references{std::move(references)} {
}

auto ReadResult::first() const -> ObjectPtr {
    if (isEmpty()) {
        return {};
    }
    return _objects.first();
}

}

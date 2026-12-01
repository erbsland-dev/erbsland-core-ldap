// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Attribute.hpp"

namespace erbsland::ldap {

Attribute::Attribute(util::List<Value> values) : _values{std::move(values)} {
}

auto Attribute::isEmpty() const -> bool {
    return !_values || _values->isEmpty();
}

auto Attribute::count() const -> unit::ItemCount {
    if (!_values) {
        return unit::ItemCount::zero();
    }
    return _values->count();
}

auto Attribute::values() const -> util::List<Value> {
    return _values.value_or(util::List<Value>{});
}

auto Attribute::first() const -> Value {
    if (isEmpty()) {
        return {};
    }
    return _values->first();
}

}

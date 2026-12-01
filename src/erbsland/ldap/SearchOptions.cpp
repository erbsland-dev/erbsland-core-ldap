// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "SearchOptions.hpp"

#include "impl/Syntax.hpp"

#include <erbsland/Literals.hpp>
#include <erbsland/ParameterFailure.hpp>

#include <cstdint>
#include <limits>

namespace erbsland::ldap {

using namespace text::literals;

SearchOptions::SearchOptions(Path base) : _base{std::move(base)}, _filter{Filter::present("objectClass"_el)} {
}

auto SearchOptions::setScope(SearchScope scope) -> SearchOptions & {
    if (scope != SearchScope::Base && scope != SearchScope::OneLevel && scope != SearchScope::Subtree) {
        throw err::ParameterFailure{"Invalid LDAP search scope."_el, "scope"_el};
    }
    _scope = scope;
    return *this;
}

auto SearchOptions::setFilter(Filter filter) -> SearchOptions & {
    _filter = std::move(filter);
    return *this;
}

auto SearchOptions::setAttributes(text::StringList attributes) -> SearchOptions & {
    impl::validateSelectors(attributes);
    _attributes = std::move(attributes);
    return *this;
}

auto SearchOptions::setSizeLimit(unit::ItemCount limit) -> SearchOptions & {
    if (limit.isFinite() && limit.toRawValue() > std::numeric_limits<std::int32_t>::max()) {
        throw err::ParameterFailure{"LDAP size limit exceeds 2147483647 entries."_el, "limit"_el};
    }
    _sizeLimit = limit;
    return *this;
}

auto SearchOptions::setTimeLimit(time::Seconds limit) -> SearchOptions & {
    if (limit.isNegative() || limit.toRawValue() > std::numeric_limits<std::int32_t>::max()) {
        throw err::ParameterFailure{"LDAP time limit must be between 0 and 2147483647 seconds."_el, "limit"_el};
    }
    _timeLimit = limit;
    return *this;
}

}

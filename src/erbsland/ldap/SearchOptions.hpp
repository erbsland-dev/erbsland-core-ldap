// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Filter.hpp"
#include "Path.hpp"
#include "SearchScope.hpp"

#include <erbsland/ItemCount.hpp>
#include <erbsland/StringList.hpp>
#include <erbsland/TimeAmounts.hpp>

namespace erbsland::ldap {

/// Describe one LDAP search.
/// @tested{OptionsTest}
class SearchOptions final {
public:
    /// Create a subtree search with the default object-class filter.
    /// @param base The base DN.
    explicit SearchOptions(Path base);

public: // accessors
    /// Get the base DN.
    [[nodiscard]] auto base() const -> Path { return _base; }
    /// Get the search scope.
    [[nodiscard]] auto scope() const -> SearchScope { return _scope; }
    /// Set the search scope.
    auto setScope(SearchScope scope) -> SearchOptions &;
    /// Get the search filter.
    [[nodiscard]] auto filter() const -> Filter { return _filter; }
    /// Set the search filter.
    auto setFilter(Filter filter) -> SearchOptions &;
    /// Get the requested attribute selectors.
    [[nodiscard]] auto attributes() const -> text::StringList { return _attributes; }
    /// Set the requested attributes. An empty list requests all user attributes.
    /// @throws err::ParseError If an attribute selector is malformed.
    auto setAttributes(text::StringList attributes) -> SearchOptions &;
    /// Get the server-side entry limit.
    [[nodiscard]] auto sizeLimit() const -> unit::ItemCount { return _sizeLimit; }
    /// Set the entry limit. Zero and infinity send an unspecified limit.
    auto setSizeLimit(unit::ItemCount limit) -> SearchOptions &;
    /// Get the server-side time limit in seconds.
    [[nodiscard]] auto timeLimit() const -> time::Seconds { return _timeLimit; }
    /// Set the server-side time limit. Zero sends an unspecified limit.
    auto setTimeLimit(time::Seconds limit) -> SearchOptions &;

private:
    Path _base;                               ///< Search base.
    SearchScope _scope{SearchScope::Subtree}; ///< Search scope.
    Filter _filter;                           ///< Search filter.
    text::StringList _attributes;             ///< Attribute selectors.
    unit::ItemCount _sizeLimit;               ///< Entry limit.
    time::Seconds _timeLimit;                 ///< Server-side time limit.
};

}

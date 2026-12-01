// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Value.hpp"

#include "impl/Codec_fwd.hpp"

#include <erbsland/ItemCount.hpp>
#include <erbsland/List.hpp>

#include <optional>

namespace erbsland::ldap {

/// A snapshot of the values of one LDAP attribute.
/// @tested{WireTest}
class Attribute final {
    friend class impl::Codec;

public:
    // defaults
    Attribute() = default;

public: // accessors
    /// Test whether the directory omitted this attribute.
    [[nodiscard]] auto isNull() const -> bool { return !_values.has_value(); }
    /// Test whether the attribute has no values.
    [[nodiscard]] auto isEmpty() const -> bool;
    /// Get the number of values.
    [[nodiscard]] auto count() const -> unit::ItemCount;
    /// Get the values in delivery order.
    [[nodiscard]] auto values() const -> util::List<Value>;
    /// Get the first value, or a null value.
    [[nodiscard]] auto first() const -> Value;

private:
    /// Create a present attribute snapshot.
    /// @param values The values, including an empty list for an attribute without values.
    explicit Attribute(util::List<Value> values);

private:
    std::optional<util::List<Value>> _values; ///< Values of a present attribute.
};

}

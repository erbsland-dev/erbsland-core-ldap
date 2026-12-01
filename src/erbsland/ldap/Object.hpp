// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Attribute.hpp"
#include "Object_fwd.hpp"
#include "Path.hpp"

#include "impl/Codec_fwd.hpp"

#include <erbsland/StringList.hpp>
#include <erbsland/StringMap.hpp>

namespace erbsland::ldap {

/// An immutable snapshot of one directory entry.
/// @tested{WireTest}
class Object final {
    friend class impl::Codec;

    struct PrivateTag {};

public:
    /// @internal Create an immutable directory entry.
    /// @param path The entry DN.
    /// @param names The original attribute descriptions in server order.
    /// @param attributes The values indexed by canonical attribute description.
    Object(Path path, text::StringList names, text::StringMap<Attribute> attributes, PrivateTag);

    // defaults/deletions
    Object(const Object &) = delete;
    auto operator=(const Object &) -> Object & = delete;

public: // accessors
    /// Get the entry distinguished name.
    [[nodiscard]] auto path() const -> Path { return _path; }
    /// Get attribute descriptions with their original server spelling.
    [[nodiscard]] auto attributeNames() const -> text::StringList { return _names; }
    /// Test whether the response includes the given attribute description.
    /// @param name The full description, including any options.
    /// @return True if present.
    [[nodiscard]] auto hasAttribute(const text::String &name) const -> bool;
    /// Look up a full description, ignoring ASCII case and option order.
    /// @param name The full description, including any options.
    /// @return The matching attribute, or a null attribute.
    [[nodiscard]] auto attribute(const text::String &name) const -> Attribute;

private:
    Path _path;                             ///< Entry DN.
    text::StringList _names;                ///< Original attribute descriptions.
    text::StringMap<Attribute> _attributes; ///< Attributes keyed by canonical description.
};

}

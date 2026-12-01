// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "ObjectPtr.hpp"
#include "ReadResult_fwd.hpp"

#include <erbsland/List.hpp>
#include <erbsland/StringList.hpp>

namespace erbsland::ldap {

/// An immutable snapshot of a completed or interrupted LDAP read.
/// @tested{SessionTest}
class ReadResult final {
    friend class Request;

    struct PrivateTag {};

public:
    /// @internal Capture the entries and references accumulated by a read.
    /// @param objects Entries in server delivery order.
    /// @param references URI alternatives grouped by source message.
    ReadResult(util::List<ObjectPtr> objects, util::List<text::StringList> references, PrivateTag);

    // defaults/deletions
    ReadResult(const ReadResult &) = delete;
    auto operator=(const ReadResult &) -> ReadResult & = delete;

public: // accessors
    /// Test whether the read produced no entries.
    [[nodiscard]] auto isEmpty() const -> bool { return _objects.isEmpty(); }
    /// Get the entries in server delivery order.
    [[nodiscard]] auto list() const -> util::List<ObjectPtr> { return _objects; }
    /// Get the first object, or a null pointer.
    [[nodiscard]] auto first() const -> ObjectPtr;
    /// Get the URI alternatives from each search reference in delivery order.
    [[nodiscard]] auto references() const -> util::List<text::StringList> { return _references; }

private:
    util::List<ObjectPtr> _objects;           ///< Entries in delivery order.
    util::List<text::StringList> _references; ///< Search reference groups.
};

}

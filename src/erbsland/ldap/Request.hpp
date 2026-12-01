// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "ObjectPtr.hpp"
#include "Request_fwd.hpp"
#include "RequestEventEditor.hpp"
#include "SearchOptions.hpp"
#include "SessionPtr.hpp"

#include <erbsland/EventSource.hpp>
#include <erbsland/List.hpp>

#include <memory>
#include <optional>

namespace erbsland::ldap {

/// A prepared one-shot LDAP read.
/// @tested{SessionTest}
class Request final : public event::EventSource {
    friend class RequestEventEditor;
    friend class Session;

    struct PrivateTag {};

public:
    /// @internal Capture options for an unsent read.
    /// @param session The session that owns the read.
    /// @param options The settings to encode.
    /// @param isGet Whether to limit the response to one entry.
    Request(const SessionPtr &session, SearchOptions options, bool isGet, PrivateTag);

public: // implement EventSource
    [[nodiscard]] auto events() -> RequestEventEditor & override;

public: // submission
    /// Submit this read once on the owning session's ready event loop.
    void send();

private:
    /// Select an outcome and queue its callbacks.
    /// @param error A failure and its partial result, or an empty value for success.
    void complete(std::optional<Error> error);

private:
    std::weak_ptr<Session> _session;          ///< Session may disappear before submission.
    SearchOptions _options;                   ///< Captured query settings.
    bool _isGet;                              ///< The read may return at most one entry.
    RequestEventEditor _editor;               ///< Stable request event editor.
    bool _submitted = false;                  ///< The request has been used.
    bool _finalDelivered = false;             ///< Handlers have been released.
    util::List<ObjectPtr> _objects;           ///< Entries received before completion.
    util::List<text::StringList> _references; ///< References received before completion.
};

}

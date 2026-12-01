// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "ConnectionOptions.hpp"
#include "GetOptions.hpp"
#include "RequestPtr.hpp"
#include "SearchOptions.hpp"
#include "Session_fwd.hpp"
#include "SessionEventEditor.hpp"
#include "SessionPtr.hpp"

#include "impl/SessionState_fwd.hpp"

#include <erbsland/ByteBlock.hpp>
#include <erbsland/EventSource.hpp>

#include <memory>
#include <optional>

namespace erbsland::ldap {

/// A one-shot LDAPv3 session owned by a Core event loop.
/// @tested{SessionTest}
class Session final : public event::EventSource {
    friend class Request;
    friend class SessionEventEditor;

    struct PrivateTag {};

public:
    /// @internal Create an inactive session.
    /// @param ownerLoop The target that owns the connection and its callbacks.
    /// @param options The settings captured for this connection.
    Session(event::EventTargetPtr ownerLoop, ConnectionOptions options, PrivateTag);
    ~Session() override;

public: // implement EventSource
    [[nodiscard]] auto events() -> SessionEventEditor & override;

public: // operations
    /// Start the connection attempt.
    void connect();
    /// Close the session and complete all outstanding requests.
    void close();
    /// Prepare a search without sending it.
    /// @param options The search settings.
    /// @return The prepared request.
    [[nodiscard]] auto searchObjects(SearchOptions options) -> RequestPtr;
    /// Prepare a base-scope object read without sending it.
    /// @param options The read settings.
    /// @return The prepared request.
    [[nodiscard]] auto getObject(GetOptions options) -> RequestPtr;
    /// Prepare a base-scope object read without sending it.
    /// @param path The entry distinguished name.
    /// @return The prepared request.
    [[nodiscard]] auto getObject(Path path) -> RequestPtr;

public: // factories
    /// Create an inactive session owned by the current event loop.
    /// @param options The connection settings.
    /// @return The new session.
    [[nodiscard]] static auto create(ConnectionOptions options) -> SessionPtr;
    /// Create an inactive session on an explicit event target.
    /// @param ownerLoop The non-null owner event target.
    /// @param options The connection settings.
    /// @return The new session.
    [[nodiscard]] static auto create(event::EventTargetPtr ownerLoop, ConnectionOptions options) -> SessionPtr;

private:
    /// Retain the current session.
    /// @return A shared pointer to this session.
    [[nodiscard]] auto self() -> SessionPtr;
    /// Capture an unsent search or get.
    /// @param options The settings to encode.
    /// @param isGet Whether the read can return at most one entry.
    /// @return The prepared request.
    [[nodiscard]] auto prepare(SearchOptions options, bool isGet) -> RequestPtr;
    /// Encode and enqueue a one-shot request.
    /// @param request The unsent request owned by this session.
    void submit(const RequestPtr &request);
    /// Start the selected Core TCP or TLS connection.
    void startTransport();
    /// Queue LDAP startup after the transport becomes active.
    void transportReady();
    /// Queue the event that allows reads to be submitted.
    void dispatchReady();
    /// Frame and dispatch incoming LDAP responses.
    /// @param data The next transport chunk.
    void receive(mem::ByteBlock data);
    /// Send queued LDAP bytes until the transport applies backpressure.
    void flushOutput();
    /// Select a terminal transport failure.
    /// @param context The details provided by Core.
    void handleNetworkError(const network::NetworkErrorContext &context);
    /// Select the terminal outcome and finish pending reads.
    /// @param error The cause of failure, or no value for a local close.
    void finish(std::optional<Error> error);
    /// Queue the terminal session callbacks and release retained state.
    /// @param error The selected cause, or no value for local closure.
    void dispatchFinal(std::optional<Error> error);
    /// Remove any echoed bind password from a diagnostic.
    /// @param message The diagnostic received during the session.
    /// @return The diagnostic with occurrences of the secret redacted.
    [[nodiscard]] auto redact(const text::String &message) const -> text::String;

private:
    std::unique_ptr<impl::SessionState> _state; ///< Session protocol and connection state.
    SessionEventEditor _editor;                 ///< Stable session event editor.
    bool _finalDelivered = false;               ///< Handlers have been released.
};

}

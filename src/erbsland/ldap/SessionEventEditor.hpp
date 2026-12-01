// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "EventFn.hpp"
#include "Session_fwd.hpp"
#include "SessionErrorFn.hpp"

#include <erbsland/EventEditor.hpp>

namespace erbsland::ldap {

/// Edit the callbacks owned by one LDAP session.
/// @tested{SessionTest}
class SessionEventEditor final : public event::EventEditor {
    friend class Session;

public: // implement EventEditor
    [[nodiscard]] auto source() const -> event::EventSourcePtr override;
    [[nodiscard]] auto target() const noexcept -> event::EventTargetPtr override;

public: // callbacks
    /// Replace the handler for transport establishment.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onConnected(EventFn callback) -> SessionEventEditor &;
    /// Replace the handler for successful simple bind.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onAuthenticated(EventFn callback) -> SessionEventEditor &;
    /// Replace the handler for read readiness.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onReady(EventFn callback) -> SessionEventEditor &;
    /// Replace the handler for session failure.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onError(SessionErrorFn callback) -> SessionEventEditor &;
    /// Replace the handler for local closure.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onClosed(EventFn callback) -> SessionEventEditor &;
    /// Replace the handler for final delivery.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onFinal(EventFn callback) -> SessionEventEditor &;

private:
    /// Create the stable callback editor.
    /// @param source The source that owns this editor.
    explicit SessionEventEditor(Session &source) noexcept;
    /// Release the registered event handlers.
    void clear() noexcept;

private:
    Session &_source;         ///< Owning source.
    EventFn _onConnected;     ///< Handler for transport establishment.
    EventFn _onAuthenticated; ///< Handler for successful simple bind.
    EventFn _onReady;         ///< Handler for read readiness.
    SessionErrorFn _onError;  ///< Handler for session failure.
    EventFn _onClosed;        ///< Handler for local closure.
    EventFn _onFinal;         ///< Handler for final delivery.
};

}

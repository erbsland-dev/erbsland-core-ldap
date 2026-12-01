// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "EventFn.hpp"
#include "ReadResultFn.hpp"
#include "Request_fwd.hpp"
#include "RequestErrorFn.hpp"

#include <erbsland/EventEditor.hpp>

namespace erbsland::ldap {

/// Edit the callbacks owned by one LDAP request.
/// @tested{SessionTest}
class RequestEventEditor final : public event::EventEditor {
    friend class Request;

public: // implement EventEditor
    [[nodiscard]] auto source() const -> event::EventSourcePtr override;
    [[nodiscard]] auto target() const noexcept -> event::EventTargetPtr override;

public: // callbacks
    /// Replace the handler for a successful result.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onResult(ReadResultFn callback) -> RequestEventEditor &;
    /// Replace the handler for a failed result.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onError(RequestErrorFn callback) -> RequestEventEditor &;
    /// Replace the handler for final delivery.
    /// @param callback The handler, or an empty function to clear it.
    /// @return This editor.
    auto onFinal(EventFn callback) -> RequestEventEditor &;

private:
    /// Create the stable callback editor.
    /// @param source The source that owns this editor.
    explicit RequestEventEditor(Request &source) noexcept;
    /// Release the registered event handlers.
    void clear() noexcept;

private:
    Request &_source;        ///< Owning source.
    ReadResultFn _onResult;  ///< Handler for a successful result.
    RequestErrorFn _onError; ///< Handler for a failed result.
    EventFn _onFinal;        ///< Handler for final delivery.
};

}

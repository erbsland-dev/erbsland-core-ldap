// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "SessionEventEditor.hpp"

#include "Session.hpp"

#include <utility>

namespace erbsland::ldap {

SessionEventEditor::SessionEventEditor(Session &source) noexcept : _source{source} {
}

auto SessionEventEditor::source() const -> event::EventSourcePtr {
    _source.verifyCurrentOwnerLoop();
    return _source.shared_from_this();
}

auto SessionEventEditor::target() const noexcept -> event::EventTargetPtr {
    return _source.ownerLoop();
}

auto SessionEventEditor::onConnected(EventFn callback) -> SessionEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onConnected = std::move(callback);
    }
    return *this;
}

auto SessionEventEditor::onAuthenticated(EventFn callback) -> SessionEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onAuthenticated = std::move(callback);
    }
    return *this;
}

auto SessionEventEditor::onReady(EventFn callback) -> SessionEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onReady = std::move(callback);
    }
    return *this;
}

auto SessionEventEditor::onError(SessionErrorFn callback) -> SessionEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onError = std::move(callback);
    }
    return *this;
}

auto SessionEventEditor::onClosed(EventFn callback) -> SessionEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onClosed = std::move(callback);
    }
    return *this;
}

auto SessionEventEditor::onFinal(EventFn callback) -> SessionEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onFinal = std::move(callback);
    }
    return *this;
}

void SessionEventEditor::clear() noexcept {
    _onConnected = {};
    _onAuthenticated = {};
    _onReady = {};
    _onError = {};
    _onClosed = {};
    _onFinal = {};
}

}

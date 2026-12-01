// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "RequestEventEditor.hpp"

#include "Request.hpp"

#include <utility>

namespace erbsland::ldap {

RequestEventEditor::RequestEventEditor(Request &source) noexcept : _source{source} {
}

auto RequestEventEditor::source() const -> event::EventSourcePtr {
    _source.verifyCurrentOwnerLoop();
    return _source.shared_from_this();
}

auto RequestEventEditor::target() const noexcept -> event::EventTargetPtr {
    return _source.ownerLoop();
}

auto RequestEventEditor::onResult(ReadResultFn callback) -> RequestEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onResult = std::move(callback);
    }
    return *this;
}

auto RequestEventEditor::onError(RequestErrorFn callback) -> RequestEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onError = std::move(callback);
    }
    return *this;
}

auto RequestEventEditor::onFinal(EventFn callback) -> RequestEventEditor & {
    _source.verifyCurrentOwnerLoop();
    if (!_source._finalDelivered) {
        _onFinal = std::move(callback);
    }
    return *this;
}

void RequestEventEditor::clear() noexcept {
    _onResult = {};
    _onError = {};
    _onFinal = {};
}

}

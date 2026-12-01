// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Request.hpp"

#include "ReadResult.hpp"
#include "ReadResultPtr.hpp"
#include "Session.hpp"

#include <erbsland/EventTarget.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/LogicFailure.hpp>

#include <memory>

namespace erbsland::ldap {

using namespace text::literals;

Request::Request(const SessionPtr &session, SearchOptions options, const bool isGet, PrivateTag) :
    EventSource{session->ownerLoop()}, _session{session}, _options{std::move(options)}, _isGet{isGet}, _editor{*this} {
}

auto Request::events() -> RequestEventEditor & {
    verifyCurrentOwnerLoop();
    return _editor;
}

void Request::send() {
    verifyCurrentOwnerLoop();
    const auto session = _session.lock();
    if (_submitted || !session) {
        throw err::LogicFailure{"The LDAP read was already sent or its session no longer exists."_el};
    }
    session->submit(std::static_pointer_cast<Request>(shared_from_this()));
}

void Request::complete(std::optional<Error> error) {
    ReadResultPtr result =
        std::make_shared<ReadResult>(std::move(_objects), std::move(_references), ReadResult::PrivateTag{});
    ownerLoop()->invoke(
        [request = std::static_pointer_cast<Request>(shared_from_this()),
            error = std::move(error),
            result = std::move(result)]() -> void {
            auto &editor = request->_editor;
            if (error) {
                if (const auto callback = editor._onError) {
                    callback(*error, result);
                }
            } else if (const auto callback = editor._onResult) {
                callback(result);
            }
            if (const auto callback = editor._onFinal) {
                callback();
            }
            request->_finalDelivered = true;
            editor.clear();
        });
}

}

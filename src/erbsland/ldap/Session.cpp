// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Session.hpp"

#include "Request.hpp"

#include "impl/Codec.hpp"
#include "impl/SessionState.hpp"

#include <erbsland/ByteBlockEditor.hpp>
#include <erbsland/Connection.hpp>
#include <erbsland/ConnectionEventEditor.hpp>
#include <erbsland/ConnectionState.hpp>
#include <erbsland/EventTarget.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/LogicFailure.hpp>
#include <erbsland/Network.hpp>
#include <erbsland/NetworkErrorPhase.hpp>
#include <erbsland/NetworkErrorReason.hpp>
#include <erbsland/NetworkSendStatus.hpp>
#include <erbsland/OutOfRangeFailure.hpp>
#include <erbsland/ParameterFailure.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/RuntimeError.hpp>
#include <erbsland/StringJoins.hpp>
#include <erbsland/TcpConnection.hpp>
#include <erbsland/TcpConnectionEventEditor.hpp>
#include <erbsland/TlsClientConnection.hpp>
#include <erbsland/TlsClientConnectionEventEditor.hpp>
#include <erbsland/TlsClientConnectOptions.hpp>

#include <algorithm>
#include <memory>

namespace erbsland::ldap {

using err::Exception;
using err::LogicFailure;
using err::OutOfRangeFailure;
using err::ParameterFailure;
using err::ParseError;
using err::RuntimeError;
using text::String;
using unit::ByteIndex;
using namespace text::literals;
using impl::Codec;
using impl::SessionState;

Session::Session(event::EventTargetPtr ownerLoop, ConnectionOptions options, PrivateTag) :
    EventSource{std::move(ownerLoop)}, _state{std::make_unique<SessionState>(std::move(options))}, _editor{*this} {
}

Session::~Session() = default;

auto Session::create(ConnectionOptions options) -> SessionPtr {
    return create(event::currentLoop(), std::move(options));
}

auto Session::create(event::EventTargetPtr ownerLoop, ConnectionOptions options) -> SessionPtr {
    return std::make_shared<Session>(std::move(ownerLoop), std::move(options), PrivateTag{});
}

auto Session::self() -> SessionPtr {
    return std::static_pointer_cast<Session>(shared_from_this());
}

auto Session::events() -> SessionEventEditor & {
    verifyCurrentOwnerLoop();
    return _editor;
}

void Session::connect() {
    verifyCurrentOwnerLoop();
    if (_state->phase != SessionState::Phase::Inactive) {
        throw LogicFailure{"An LDAP session can only be connected once."_el};
    }
    _state->phase = SessionState::Phase::Connecting;
    _state->activeSession = self();
    ownerLoop()->invoke([session = self()]() -> void { session->startTransport(); });
}

void Session::close() {
    verifyCurrentOwnerLoop();
    finish(std::nullopt);
}

auto Session::prepare(SearchOptions options, const bool isGet) -> RequestPtr {
    verifyCurrentOwnerLoop();
    if (_state->phase == SessionState::Phase::Terminal) {
        throw LogicFailure{"The LDAP session is closing or closed."_el};
    }
    return std::make_shared<Request>(self(), std::move(options), isGet, Request::PrivateTag{});
}

auto Session::searchObjects(SearchOptions options) -> RequestPtr {
    return prepare(std::move(options), false);
}

auto Session::getObject(GetOptions options) -> RequestPtr {
    auto search = SearchOptions{options.path()};
    search.setScope(SearchScope::Base).setAttributes(options.attributes());
    return prepare(std::move(search), true);
}

auto Session::getObject(Path path) -> RequestPtr {
    return getObject(GetOptions{std::move(path)});
}

void Session::submit(const RequestPtr &request) {
    if (_state->phase != SessionState::Phase::Ready) {
        throw LogicFailure{"The LDAP session is not ready to send a read."_el};
    }
    request->_submitted = true;
    const auto id = _state->allocateId();
    try {
        auto bytes = Codec::search(id, request->_options);
        _state->pending.set(id, request);
        _state->output.push_back(std::move(bytes));
    } catch (const OutOfRangeFailure &) {
        request->complete(
            Error{
                ErrorKind::Protocol,
                "Could not send the LDAP read"_el,
                "The request exceeds the BER encoding limits."_el});
        return;
    }
    flushOutput();
}

void Session::startTransport() {
    if (_state->phase != SessionState::Phase::Connecting) {
        return;
    }
    const auto weak = std::weak_ptr<Session>{self()};
    const auto established = [weak]() -> void {
        if (const auto session = weak.lock()) {
            session->transportReady();
        }
    };
    const auto handlers = [weak](network::ConnectionEventEditor &editor) -> void {
        editor
            .onData([weak](mem::ByteBlock bytes) -> void {
                if (const auto session = weak.lock()) {
                    session->receive(std::move(bytes));
                }
            })
            .onWritable([weak]() -> void {
                if (const auto session = weak.lock()) {
                    session->flushOutput();
                }
            })
            .onError([weak](const network::NetworkErrorContext &context) -> void {
                if (const auto session = weak.lock()) {
                    session->handleNetworkError(context);
                }
            })
            .onClosed([weak](const network::ConnectionCloseContext &) -> void {
                if (const auto session = weak.lock();
                    session && session->_state->phase != SessionState::Phase::Terminal) {
                    session->finish(
                        Error{
                            ErrorKind::Network,
                            "LDAP connection closed"_el,
                            "The LDAP peer closed the connection."_el});
                }
            })
            .onFinal([weak]() -> void {
                if (const auto session = weak.lock(); session && session->_state->waitForTransport) {
                    session->_state->waitForTransport = false;
                    session->dispatchFinal(std::nullopt);
                }
            });
    };
    const auto setupFailed = [this](const Exception &failure) -> void {
        auto context = network::NetworkErrorContext{"LDAP connection setup failed"_el, failure.reason()};
        context.setReason(network::NetworkErrorReason::ConfigurationFailed)
            .setPhase(network::NetworkErrorPhase::Configuration);
        handleNetworkError(context);
    };
    try {
        auto &network = ownerLoop()->get<network::Network>();
        const auto endpoint = _state->options.endpoint();
        if (_state->options.transport() == Transport::Tls) {
            const auto connection = network.createTlsClientConnection();
            _state->connection = connection;
            handlers(connection->events().onHandshakeCompleted(established));
            auto options = network::TlsClientConnectOptions{};
            options.setConfigurationLabel(_state->options.tlsProfile());
            connection->connect(endpoint, std::move(options));
        } else {
            const auto connection = network.createTcpConnection();
            _state->connection = connection;
            handlers(connection->events().onConnected(established));
            connection->connect(endpoint);
        }
    } catch (const RuntimeError &failure) {
        setupFailed(failure);
    } catch (const ParameterFailure &failure) {
        setupFailed(failure);
    }
}

void Session::transportReady() {
    if (_state->phase != SessionState::Phase::Connecting) {
        return;
    }
    _state->phase = SessionState::Phase::Connected;
    ownerLoop()->invoke([session = self()]() -> void {
        auto &state = *session->_state;
        if (state.phase != SessionState::Phase::Connected) {
            return;
        }
        if (const auto callback = session->_editor._onConnected) {
            callback();
        }
        if (state.phase != SessionState::Phase::Connected) {
            return;
        }
        if (state.options.authentication() == Authentication::None) {
            session->dispatchReady();
            return;
        }
        state.phase = SessionState::Phase::Binding;
        state.bindId = state.allocateId();
        try {
            state.output.push_back(Codec::bind(state.bindId, state.options.username(), state.options._password));
        } catch (const OutOfRangeFailure &) {
            session->finish(
                Error{
                    ErrorKind::Protocol,
                    "Could not send the LDAP simple bind"_el,
                    "The request exceeds the BER encoding limit."_el});
            return;
        }
        session->flushOutput();
    });
}

void Session::dispatchReady() {
    ownerLoop()->invoke([session = self()]() -> void {
        auto &phase = session->_state->phase;
        if (phase != SessionState::Phase::Connected && phase != SessionState::Phase::Authenticated) {
            return;
        }
        phase = SessionState::Phase::Ready;
        if (const auto callback = session->_editor._onReady) {
            callback();
        }
    });
}

void Session::flushOutput() {
    if (_state->phase == SessionState::Phase::Terminal || !_state->connection) {
        return;
    }
    auto &output = _state->output;
    auto &offset = _state->outputOffset;
    const auto maximum = std::min(
        _state->connection->bufferLimits().send(), network::TlsClientConnectOptions::cMaximumApplicationSendLength);
    while (!output.empty()) {
        const auto &message = output.front();
        const auto end = ByteIndex::end(message.length());
        const auto length = std::min(offset.absoluteDistanceTo(end), maximum);
        const auto status = _state->connection->send(message.slice(offset, length));
        if (status.wouldBlock()) {
            return;
        }
        if (status.isClosed()) {
            // The transport owns the terminal diagnosis. Its callbacks can already be queued.
            return;
        }
        offset += length;
        if (offset == end) {
            output.pop_front();
            offset = {};
        }
    }
}

void Session::receive(mem::ByteBlock data) {
    if (_state->phase == SessionState::Phase::Terminal) {
        return;
    }
    const auto ldapError = [this](const Codec::Result &result, const String &title, String reason = {}) -> Error {
        if (reason.isEmpty()) {
            reason = redact(result.diagnostic);
        } else if (!result.diagnostic.isEmpty()) {
            reason = text::join(reason, " Server diagnostic: "_el, redact(result.diagnostic));
        }
        if (reason.isEmpty()) {
            reason = "The LDAP server returned an error code without a diagnostic."_el;
        }
        auto error = Error{ErrorKind::Ldap, title, std::move(reason)};
        error._resultCode = result.code;
        error._matchedDn = result.matchedDn;
        error._referralUrls = result.referrals;
        return error;
    };
    auto &input = _state->input;
    if (!input.isEmpty()) {
        input.append(data);
        data = input;
        input = {};
    }
    auto position = ByteIndex::zero();
    const auto end = ByteIndex::end(data.length());
    try {
        while (position < end && _state->phase != SessionState::Phase::Terminal) {
            const auto remainder = data.slice(position, end);
            const auto length = Codec::frameLength(remainder);
            if (!length) {
                input.append(remainder);
                return;
            }
            const auto [id, operation] = Codec::message(remainder.slice(ByteIndex::zero(), *length));
            position += *length;
            const auto tag = operation.tagNumber();
            if (id == 0 && tag == Codec::ExtendedResponse) {
                const auto result = Codec::result(operation);
                if (Codec::isDisconnectNotice(operation)) {
                    if (result.code == 0) {
                        finish(
                            Error{
                                ErrorKind::Network,
                                "LDAP connection closed"_el,
                                "The LDAP server sent a disconnect notice."_el});
                    } else {
                        finish(ldapError(result, "LDAP server ended the session"_el));
                    }
                }
                continue;
            }
            if (_state->phase == SessionState::Phase::Binding && id == _state->bindId && tag == Codec::BindResponse) {
                const auto result = Codec::result(operation);
                if (result.code != 0) {
                    constexpr auto cInvalidDnSyntax = 34;
                    constexpr auto cInvalidCredentials = 49;
                    auto reason = String{};
                    if (result.code == cInvalidDnSyntax) {
                        reason =
                            "The server rejected the bind identity as an invalid distinguished name. "
                            "Check the bind username and use a DN or another identity format accepted by the server."_el;
                    } else if (result.code == cInvalidCredentials) {
                        reason = "The server rejected the bind credentials. Check the bind username and password."_el;
                    }
                    finish(ldapError(result, "LDAP simple bind failed"_el, std::move(reason)));
                    continue;
                }
                _state->phase = SessionState::Phase::Authenticated;
                ownerLoop()->invoke([session = self()]() -> void {
                    if (session->_state->phase != SessionState::Phase::Authenticated) {
                        return;
                    }
                    if (const auto callback = session->_editor._onAuthenticated) {
                        callback();
                    }
                    session->dispatchReady();
                });
                continue;
            }
            auto &pending = _state->pending;
            const auto request = pending.get(id, RequestPtr{});
            if (!request) {
                throw ParseError{"Unexpected LDAP response message ID."_el};
            }
            if (tag == Codec::SearchEntry) {
                if (request->_isGet && !request->_objects.isEmpty()) {
                    throw ParseError{"An LDAP object read returned more than one entry."_el};
                }
                request->_objects.append(Codec::entry(operation));
            } else if (tag == Codec::SearchReference) {
                request->_references.append(Codec::reference(operation));
            } else if (tag == Codec::SearchDone) {
                const auto result = Codec::result(operation);
                if (result.code == 0) {
                    request->complete(std::nullopt);
                } else {
                    request->complete(ldapError(result, "LDAP read failed"_el));
                }
                pending.remove(id);
            } else {
                throw ParseError{"Unexpected operation in LDAP search response."_el};
            }
        }
    } catch (const ParseError &failure) {
        finish(Error{ErrorKind::Protocol, "Could not process the LDAP response"_el, redact(failure.reason())});
    }
}

auto Session::redact(const text::String &message) const -> text::String {
    const auto &password = _state->options._password;
    if (password.isEmpty() || !password.isEncodingValid()) {
        return message;
    }
    return message.replacedAll(password, "[redacted]"_el);
}

void Session::handleNetworkError(const network::NetworkErrorContext &context) {
    if (_state->phase == SessionState::Phase::Terminal) {
        return;
    }
    auto error = Error{ErrorKind::Network, redact(context.title()), redact(context.description())};
    error._networkContext = context;
    finish(std::move(error));
}

void Session::finish(std::optional<Error> error) {
    auto &state = *_state;
    if (state.phase == SessionState::Phase::Terminal) {
        return;
    }
    const auto ready = state.phase == SessionState::Phase::Ready;
    state.phase = SessionState::Phase::Terminal;
    const auto requestError =
        error.value_or(Error{ErrorKind::SessionClosed, "LDAP read interrupted"_el, "The LDAP session was closed."_el});
    for (const auto &[id, request] : state.pending) {
        request->complete(requestError);
    }
    state.pending.clear();
    auto &connection = state.connection;
    if (connection && !error && ready && state.output.empty() &&
        connection->state() == network::ConnectionState::Active &&
        connection->send(Codec::unbind(state.allocateId())).isAccepted()) {
        state.waitForTransport = true;
        connection->close();
        return;
    }
    state.output.clear();
    if (connection) {
        connection->abort();
    }
    dispatchFinal(std::move(error));
}

void Session::dispatchFinal(std::optional<Error> error) {
    ownerLoop()->invoke([session = self(), error = std::move(error)]() -> void {
        auto &editor = session->_editor;
        if (error) {
            if (const auto callback = editor._onError) {
                callback(*error);
            }
        } else if (const auto callback = editor._onClosed) {
            callback();
        }
        if (const auto callback = editor._onFinal) {
            callback();
        }
        session->_finalDelivered = true;
        editor.clear();
        session->_state->connection.reset();
        session->_state->options.setAnonymous();
        session->_state->input = {};
        session->_state->activeSession.reset();
    });
}

}

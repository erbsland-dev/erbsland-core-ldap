// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0

#include <erbsland/all_ldap.hpp>
#include <erbsland/asn1/Asn1Node.hpp>
#include <erbsland/ber/BerEncoder.hpp>
#include <erbsland/ber/BerParser.hpp>
#include <erbsland/ByteBlockEditor.hpp>
#include <erbsland/ByteRange.hpp>
#include <erbsland/EventLoop.hpp>
#include <erbsland/IpEndpoint.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/LogicFailure.hpp>
#include <erbsland/Network.hpp>
#include <erbsland/StringEditor.hpp>
#include <erbsland/StringList.hpp>
#include <erbsland/TcpConnection.hpp>
#include <erbsland/TcpConnectionEventEditor.hpp>
#include <erbsland/TcpConnectionRequest.hpp>
#include <erbsland/TcpListener.hpp>
#include <erbsland/TcpListenerEventEditor.hpp>
#include <erbsland/TimeDelta.hpp>
#include <erbsland/TimePoint.hpp>
#include <erbsland/unittest/UnitTest.hpp>

#include <functional>

using namespace el::text::literals;

TESTED_TARGETS(Session SessionEventEditor Request RequestEventEditor ReadResult Error)
class SessionTest final : public el::UnitTest {
    using Encoder = el::data::ber::BerEncoder;
    using Parser = el::data::ber::BerParser;
    using Node = el::data::asn1::Asn1Node;
    using TagClass = el::data::asn1::Asn1TagClass;
    using EventLog = el::StringList;
    using Script = std::function<void(std::int64_t, const Node &)>;
    using StartFn = std::function<void(el::ldap::ConnectionOptions)>;

public:
    void testCloseBeforeConnectAndLifetime() {
        auto loop = el::EventLoop::create();
        auto weak = std::weak_ptr<el::ldap::Session>{};
        auto log = EventLog{};
        loop->invoke([&]() -> void {
            auto session = el::ldap::Session::create(loop, {});
            weak = session;
            auto request = session->getObject(el::ldap::Path{});
            REQUIRE_THROWS_AS(el::LogicFailure, request->send());
            session->events().onClosed([&]() -> void { log.append("closed"_el); }).onFinal([&]() -> void {
                log.append("final"_el);
            });
            REQUIRE_EQUAL(session->events().target(), session->ownerLoop());
            REQUIRE_EQUAL(session->events().source(), session);
            session->close();
            session->close();
            REQUIRE(log.isEmpty());
            REQUIRE_THROWS_AS(el::LogicFailure, request->send());
            REQUIRE_THROWS_AS(el::LogicFailure, session->connect());
        });
        (void)loop->runUntilIdle();
        REQUIRE((log == EventLog{"closed"_el, "final"_el}));
        REQUIRE(weak.expired());
    }

    void testInterleavedReadsAndPartialResult() {
        auto log = EventLog{};
        auto one = std::weak_ptr<el::ldap::Request>{};
        auto saved = el::ldap::ReadResultPtr{};
        auto session = el::ldap::SessionPtr{};
        auto firstId = std::int64_t{0};
        runPeer(
            [&](const std::int64_t id, const Node &operation) -> void {
                if (operation.tagNumber() == 2) {
                    return;
                }
                REQUIRE_EQUAL(operation.tagNumber(), 3U);
                if (firstId == 0) {
                    firstId = id;
                    return;
                }
                auto stream = el::ByteBlockEditor{};
                stream.append(entry(firstId, "cn=first"_el));
                stream.append(response(id, 5, 0));
                stream.append(reference(firstId));
                stream.append(response(firstId, 5, 4, "size limit"_el));
                const auto head = stream.slice(el::ByteIndex::zero(), el::ByteCount{3U});
                REQUIRE(_peer->send(head).isAccepted());
                const auto tail = stream.slice(el::ByteIndex{3U}, stream.endIndex());
                _loop->invoke([this, tail]() -> void { REQUIRE(_peer->send(tail).isAccepted()); });
            },
            [&](el::ldap::ConnectionOptions options) -> void {
                session = el::ldap::Session::create(options);
                auto request = session->searchObjects(el::ldap::SearchOptions{el::ldap::Path{}});
                one = request;
                request->events()
                    .onError([&](const el::ldap::Error &error, el::ldap::ReadResultPtr partial) -> void {
                        REQUIRE_EQUAL(error.kind(), el::ldap::ErrorKind::Ldap);
                        REQUIRE_EQUAL(error.resultCode().value(), 4);
                        REQUIRE_EQUAL(error.message(), "size limit"_el);
                        saved = partial;
                        log.append("partial"_el);
                        session->close();
                    })
                    .onFinal([&]() -> void { log.append("one final"_el); });
                session->events()
                    .onConnected([&]() -> void { log.append("connected"_el); })
                    .onReady([&, request]() -> void {
                        log.append("ready"_el);
                        request->send();
                        REQUIRE_THROWS_AS(el::LogicFailure, request->send());
                        auto sibling = session->getObject(el::ldap::Path{});
                        sibling->events()
                            .onResult([&](el::ldap::ReadResultPtr result) -> void {
                                REQUIRE(result->isEmpty());
                                log.append("empty"_el);
                            })
                            .onFinal([&]() -> void { log.append("two final"_el); });
                        sibling->send();
                        session->events().onReady({});
                    })
                    .onClosed([&]() -> void { log.append("closed"_el); })
                    .onFinal([&]() -> void {
                        log.append("session final"_el);
                        _done = true;
                    });
                session->connect();
                REQUIRE(log.isEmpty());
            });
        REQUIRE(
            (log ==
                EventLog{
                    "connected"_el,
                    "ready"_el,
                    "empty"_el,
                    "two final"_el,
                    "partial"_el,
                    "one final"_el,
                    "closed"_el,
                    "session final"_el}));
        REQUIRE(one.expired());
        session.reset();
        REQUIRE(saved != nullptr);
        REQUIRE_EQUAL(saved->list().count(), el::ItemCount{1U});
        REQUIRE_EQUAL(saved->first()->path().toString(), "cn=first"_el);
        REQUIRE_EQUAL(saved->references().first().count(), el::ItemCount{2U});
    }

    void testCloseFromResultPreservesSelectedOutcomeAndInterruptsSibling() {
        auto log = EventLog{};
        auto session = el::ldap::SessionPtr{};
        auto selectedId = std::int64_t{0};
        runPeer(
            [&](const std::int64_t id, const Node &operation) -> void {
                if (operation.tagNumber() == 2) {
                    return;
                }
                REQUIRE_EQUAL(operation.tagNumber(), 3U);
                if (selectedId == 0) {
                    selectedId = id;
                    return;
                }
                auto bytes = el::ByteBlockEditor{entry(id, "cn=partial"_el)};
                bytes.append(response(selectedId, 5, 0));
                REQUIRE(_peer->send(bytes).isAccepted());
            },
            [&](el::ldap::ConnectionOptions options) -> void {
                session = el::ldap::Session::create(options);
                session->events()
                    .onReady([&]() -> void {
                        auto completed = session->getObject(el::ldap::Path{});
                        completed->events()
                            .onResult([&](el::ldap::ReadResultPtr result) -> void {
                                REQUIRE(result->isEmpty());
                                log.append("result"_el);
                                session->close();
                            })
                            .onFinal([&]() -> void { log.append("result final"_el); });
                        auto pending = session->searchObjects(el::ldap::SearchOptions{el::ldap::Path{}});
                        pending->events()
                            .onError([&](const el::ldap::Error &error, el::ldap::ReadResultPtr partial) -> void {
                                REQUIRE_EQUAL(error.kind(), el::ldap::ErrorKind::SessionClosed);
                                REQUIRE_FALSE(error.resultCode().has_value());
                                REQUIRE_EQUAL(partial->first()->path().toString(), "cn=partial"_el);
                                log.append("partial"_el);
                            })
                            .onFinal([&]() -> void { log.append("partial final"_el); });
                        completed->send();
                        pending->send();
                    })
                    .onClosed([&]() -> void { log.append("closed"_el); })
                    .onFinal([&]() -> void { _done = true; });
                session->connect();
            });
        REQUIRE((log == EventLog{"result"_el, "result final"_el, "partial"_el, "partial final"_el, "closed"_el}));
    }

    void testEncodingLimitLeavesSessionUsable() {
        auto log = EventLog{};
        auto session = el::ldap::SessionPtr{};
        runPeer(
            [&](const std::int64_t id, const Node &operation) -> void {
                if (operation.tagNumber() == 2) {
                    return;
                }
                REQUIRE_EQUAL(operation.tagNumber(), 3U);
                const auto filter = operation.child(el::ItemIndex{6U});
                REQUIRE(filter.matches({TagClass::Context, 7}, false));
                REQUIRE(_peer->send(response(id, 5, 0)).isAccepted());
            },
            [&](el::ldap::ConnectionOptions options) -> void {
                session = el::ldap::Session::create(options);
                session->events()
                    .onReady([&]() -> void {
                        auto deep = el::StringEditor{};
                        for (auto level = 0; level < 40; ++level) {
                            deep.append("(!"_el);
                        }
                        deep.append("(cn=*)"_el);
                        deep.append(U')', el::CpCount{40U});
                        auto query = el::ldap::SearchOptions{el::ldap::Path{}};
                        query.setFilter(el::ldap::Filter::fromStringOrThrow(deep));
                        auto oversized = session->searchObjects(query);
                        oversized->events()
                            .onError([&](const el::ldap::Error &error, el::ldap::ReadResultPtr partial) -> void {
                                REQUIRE_EQUAL(error.kind(), el::ldap::ErrorKind::Protocol);
                                REQUIRE(partial->isEmpty());
                                log.append("encoding error"_el);
                            })
                            .onFinal([&]() -> void { log.append("encoding final"_el); });
                        auto valid = session->getObject(el::ldap::Path{});
                        valid->events()
                            .onResult([&](el::ldap::ReadResultPtr) -> void { log.append("valid"_el); })
                            .onFinal([&]() -> void { session->close(); });
                        oversized->send();
                        valid->send();
                    })
                    .onFinal([&]() -> void { _done = true; });
                session->connect();
            });
        REQUIRE((log == EventLog{"encoding error"_el, "encoding final"_el, "valid"_el}));
    }

    void testSimpleBindAndNoSuchObject() {
        auto log = EventLog{};
        auto session = el::ldap::SessionPtr{};
        runPeer(
            [&](const std::int64_t id, const Node &operation) -> void {
                switch (operation.tagNumber()) {
                case 0:
                    REQUIRE_EQUAL(operation.child(el::ItemIndex{0U}).toInteger().value(), 3);
                    REQUIRE(_peer->send(response(id, 1, 0)).isAccepted());
                    break;
                case 3:
                    REQUIRE(_peer->send(response(id, 5, 32, "missing"_el)).isAccepted());
                    break;
                case 2:
                    break;
                default:
                    REQUIRE(false);
                }
            },
            [&](el::ldap::ConnectionOptions options) -> void {
                options.setSimpleBind("reader@example.test"_el, "test-secret"_el);
                session = el::ldap::Session::create(options);
                session->events()
                    .onConnected([&]() -> void { log.append("connected"_el); })
                    .onAuthenticated([&]() -> void { log.append("authenticated"_el); })
                    .onReady([&]() -> void {
                        log.append("ready"_el);
                        auto request = session->getObject(el::ldap::Path{});
                        request->events()
                            .onError([&](const el::ldap::Error &error, el::ldap::ReadResultPtr partial) -> void {
                                REQUIRE_EQUAL(error.resultCode().value(), 32);
                                REQUIRE(partial->isEmpty());
                                log.append("missing"_el);
                            })
                            .onFinal([&]() -> void { session->close(); });
                        request->send();
                    })
                    .onFinal([&]() -> void { _done = true; });
                session->connect();
            });
        REQUIRE((log == EventLog{"connected"_el, "authenticated"_el, "ready"_el, "missing"_el}));
    }

    void testRejectedBindKeepsServerCodeAndRedactsPassword() {
        auto log = EventLog{};
        auto weak = std::weak_ptr<el::ldap::Session>{};
        runPeer(
            [&](const std::int64_t id, const Node &operation) -> void {
                REQUIRE_EQUAL(operation.tagNumber(), 0U);
                REQUIRE(_peer->send(response(id, 1, 49, "Rejected test-secret"_el)).isAccepted());
            },
            [&](el::ldap::ConnectionOptions options) -> void {
                options.setSimpleBind("reader"_el, "test-secret"_el);
                auto session = el::ldap::Session::create(options);
                weak = session;
                session->events()
                    .onConnected([&]() -> void { log.append("connected"_el); })
                    .onAuthenticated([&]() -> void { log.append("authenticated"_el); })
                    .onReady([&]() -> void { log.append("ready"_el); })
                    .onError([&](const el::ldap::Error &error) -> void {
                        REQUIRE_EQUAL(error.resultCode().value(), 49);
                        REQUIRE_EQUAL(error.title(), "LDAP simple bind failed"_el);
                        REQUIRE_EQUAL(
                            error.message(),
                            "The server rejected the bind credentials. Check the bind username and password. "
                            "Server diagnostic: Rejected [redacted]"_el);
                        log.append("error"_el);
                    })
                    .onFinal([&]() -> void { _done = true; });
                session->connect();
            });
        REQUIRE((log == EventLog{"connected"_el, "error"_el}));
        REQUIRE(weak.expired());
    }

    void testProtocolAndNetworkFailureKeepPartialEntries() {
        for (const auto kind : {el::ldap::ErrorKind::Protocol, el::ldap::ErrorKind::Network}) {
            auto log = EventLog{};
            auto session = el::ldap::SessionPtr{};
            runPeer(
                [&](const std::int64_t id, const Node &) -> void {
                    auto bytes = el::ByteBlockEditor{entry(id, "cn=partial"_el)};
                    if (kind == el::ldap::ErrorKind::Protocol) {
                        bytes.append(el::Byte{0xffU});
                    }
                    REQUIRE(_peer->send(bytes).isAccepted());
                    if (kind == el::ldap::ErrorKind::Network) {
                        _peer->close();
                    }
                },
                [&](el::ldap::ConnectionOptions options) -> void {
                    session = el::ldap::Session::create(options);
                    session->events()
                        .onReady([&]() -> void {
                            auto request = session->searchObjects(el::ldap::SearchOptions{el::ldap::Path{}});
                            request->events()
                                .onError([&](const el::ldap::Error &error, el::ldap::ReadResultPtr partial) -> void {
                                    REQUIRE_EQUAL(error.kind(), kind);
                                    REQUIRE_EQUAL(partial->first()->path().toString(), "cn=partial"_el);
                                    log.append("read error"_el);
                                })
                                .onFinal([&]() -> void { log.append("read final"_el); });
                            request->send();
                        })
                        .onError([&](const el::ldap::Error &error) -> void {
                            REQUIRE_EQUAL(error.kind(), kind);
                            log.append("session error"_el);
                        })
                        .onFinal([&]() -> void { _done = true; });
                    session->connect();
                });
            REQUIRE((log == EventLog{"read error"_el, "read final"_el, "session error"_el}));
        }
    }

    void testCloseFromConnectedSuppressesStartupEvents() {
        auto log = EventLog{};
        auto session = el::ldap::SessionPtr{};
        runPeer(
            [&](std::int64_t, const Node &) -> void { REQUIRE(false); },
            [&](el::ldap::ConnectionOptions options) -> void {
                options.setSimpleBind("reader"_el, "test-secret"_el);
                session = el::ldap::Session::create(options);
                session->events()
                    .onConnected([&]() -> void {
                        log.append("connected"_el);
                        session->close();
                    })
                    .onReady([&]() -> void { log.append("ready"_el); })
                    .onAuthenticated([&]() -> void { log.append("authenticated"_el); })
                    .onClosed([&]() -> void { log.append("closed"_el); })
                    .onFinal([&]() -> void { _done = true; });
                session->connect();
            });
        REQUIRE((log == EventLog{"connected"_el, "closed"_el}));
    }

private:
    void runPeer(Script script, StartFn start) {
        _done = false;
        _input = {};
        _loop = el::EventLoop::create();
        _loop->invoke([this, &script, &start]() -> void {
            _listener = _loop->get<el::Network>().createTcpListener();
            _listener->events()
                .onListening([this, &start]() -> void {
                    const auto local = _listener->localEndpoint().value();
                    auto options = el::ldap::ConnectionOptions{el::HostEndpoint{local.address(), local.port()}};
                    options.setTransport(el::ldap::Transport::Tcp);
                    start(options);
                })
                .onConnection([this, &script](el::TcpConnectionRequestPtr incoming) -> void {
                    _peer = _loop->get<el::Network>().createTcpConnection();
                    _peer->events().onData([this, &script](const el::ByteBlock &data) -> void {
                        _input.append(data);
                        while (const auto length = Parser::frameLength(_input)) {
                            const auto root = Parser::parseOrThrow(_input.slice(el::ByteIndex::zero(), *length));
                            _input.remove(el::ByteRange::fromLength(*length));
                            script(root.child(el::ItemIndex{0U}).toInteger().value(), root.child(el::ItemIndex{1U}));
                        }
                    });
                    _peer->accept(std::move(incoming));
                });
            _listener->start(el::IpEndpoint{el::IpAddress::loopbackV4(), el::Port{}});
        });
        const auto deadline = el::TimePoint::inFuture(el::TimeDelta::seconds(3));
        while (!_done && el::TimePoint::now() < deadline) {
            (void)_loop->runOnce(el::TimeDelta::milliseconds(20));
            if (auto error = _loop->takeError()) {
                std::rethrow_exception(error);
            }
        }
        _loop->invoke([this]() -> void {
            if (_peer) {
                _peer->abort();
            }
            if (_listener) {
                _listener->close();
            }
        });
        (void)_loop->runUntilIdle();
        _peer.reset();
        _listener.reset();
        _loop.reset();
        REQUIRE(_done);
    }

    static auto response(const std::int64_t id, const unsigned tag, const int code, const el::String &diagnostic = {})
        -> el::ByteBlock {
        auto encoder = Encoder{};
        const auto root = encoder.beginSequence();
        encoder.appendInteger(id);
        const auto op = encoder.beginConstructed({TagClass::Application, tag});
        encoder.appendEnumerated(code);
        encoder.appendOctetText({});
        encoder.appendOctetText(diagnostic);
        encoder.end(op);
        encoder.end(root);
        return encoder.encoded();
    }

    static auto entry(const std::int64_t id, const el::String &dn) -> el::ByteBlock {
        auto encoder = Encoder{};
        const auto root = encoder.beginSequence();
        encoder.appendInteger(id);
        const auto op = encoder.beginConstructed({TagClass::Application, 4});
        encoder.appendOctetText(dn);
        encoder.end(encoder.beginSequence());
        encoder.end(op);
        encoder.end(root);
        return encoder.encoded();
    }

    static auto reference(const std::int64_t id) -> el::ByteBlock {
        auto encoder = Encoder{};
        const auto root = encoder.beginSequence();
        encoder.appendInteger(id);
        const auto op = encoder.beginConstructed({TagClass::Application, 19});
        encoder.appendOctetText("ldap://first.example.test"_el);
        encoder.appendOctetText("ldap://second.example.test"_el);
        encoder.end(op);
        encoder.end(root);
        return encoder.encoded();
    }

    el::EventLoopPtr _loop;
    el::TcpListenerPtr _listener;
    el::TcpConnectionPtr _peer;
    el::ByteBlockEditor _input;
    bool _done = false;
};

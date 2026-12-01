// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "QueryApplication.hpp"

#include <erbsland/EventTarget.hpp>
#include <erbsland/ldap/Request.hpp>
#include <erbsland/ldap/Session.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/StandardStreams.hpp>
#include <erbsland/StringEditor.hpp>
#include <erbsland/U8StringConstIterator.hpp>

namespace erbsland::ldap::query {

using namespace text::literals;
using text::String;

auto QueryApplication::main() -> unit::ExitCode {
    loop()->invoke([this]() -> void { start(); });
    return runMainEventLoop();
}

void QueryApplication::start() {
    _session = Session::create(std::move(_connection));
    _session->events()
        .onReady([this]() -> void { submitReads(); })
        .onError([this](const Error &error) -> void {
            _failed = true;
            reportError("LDAP session"_el, error);
        })
        .onFinal([this]() -> void { finish(); });
    _session->connect();
}

void QueryApplication::submitReads() {
    _inFlight = _reads.size();
    for (auto &read : _reads) {
        auto request = std::visit(
            [this](const auto &queryOptions) -> RequestPtr {
                using Options = std::decay_t<decltype(queryOptions)>;
                if constexpr (std::is_same_v<Options, SearchOptions>) {
                    return _session->searchObjects(queryOptions);
                } else {
                    return _session->getObject(queryOptions);
                }
            },
            read.options);
        request->events()
            .onResult([&read](ReadResultPtr result) -> void { read.result = std::move(result); })
            .onError([&read](const Error &error, ReadResultPtr partial) -> void {
                read.error = error;
                read.result = std::move(partial);
            })
            .onFinal([this]() -> void {
                if (--_inFlight == 0) {
                    _session->close();
                }
            });
        request->send();
    }
}

void QueryApplication::reportError(const String &context, const Error &error) const {
    const auto safe = [](const String &input) -> String {
        auto output = text::StringEditor{};
        for (const auto character : input) {
            const auto code = character.toRawValue();
            if (code < 0x20U || (code >= 0x7fU && code <= 0x9fU)) {
                output.append(U' ');
            } else {
                output.append(character);
            }
        }
        return output;
    };
    auto line = text::StringEditor{safe(context)};
    if (const auto code = error.resultCode()) {
        line.append(" (LDAP "_el).append(String::fromInteger(*code)).append(U')');
    }
    line.append(": "_el).append(safe(error.message()));
    (void)stream::io::printErrorLine(String{line});
    if (!error.matchedDn().isEmpty()) {
        (void)stream::io::printErrorLine("  Matched DN: "_el, safe(error.matchedDn()));
    }
    for (const auto &uri : error.referralUrls()) {
        (void)stream::io::printErrorLine("  Referral: "_el, safe(uri));
    }
}

void QueryApplication::finish() {
    for (const auto &read : _reads) {
        if (read.result) {
            _output->write(*read.result);
        }
        if (read.error) {
            _failed = true;
            const auto dn = std::visit(
                [](const auto &queryOptions) -> Path {
                    using Options = std::decay_t<decltype(queryOptions)>;
                    if constexpr (std::is_same_v<Options, SearchOptions>) {
                        return queryOptions.base();
                    } else {
                        return queryOptions.path();
                    }
                },
                read.options);
            reportError(String::fromJoined({"LDAP read "_el, dn.toString()}), *read.error);
        }
    }
    quit(_failed ? unit::ExitCode::failure() : unit::ExitCode::success());
}

}

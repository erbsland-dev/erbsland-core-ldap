// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0

#include <erbsland/all_ldap.hpp>
#include <erbsland/Application.hpp>
#include <erbsland/EventTarget.hpp>
#include <erbsland/HostName.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/StandardStreams.hpp>
#include <erbsland/StringList.hpp>

namespace ldap = erbsland::ldap;
using namespace el::text::literals;

class DirectoryReader final : public el::Application {
public:
    using Application::Application;

protected: // implement Application
    auto main() -> el::ExitCode override {
        loop()->invoke([this]() -> void { connect(); });
        return runMainEventLoop();
    }

private:
    void connect() {
        const auto host = el::HostName::fromStringOrThrow("directory.example.org"_el);
        _session = ldap::Session::create(ldap::ConnectionOptions{host});
        _session->events()
            .onReady([this]() -> void { readNamingContexts(); })
            .onError([this](const ldap::Error &error) -> void { report(error); })
            .onFinal([this]() -> void { quit(_exitCode); });
        _session->connect();
    }

    void readNamingContexts() {
        auto options = ldap::GetOptions{ldap::Path{}}; // The empty DN selects the root DSE.
        options.setAttributes(el::StringList{"namingContexts"_el});
        auto request = _session->getObject(options);
        request->events()
            .onResult([](ldap::ReadResultPtr result) -> void {
                if (const auto root = result->first()) {
                    for (const auto &value : root->attribute("namingContexts"_el).values()) {
                        (void)el::io::printLine(value.toStringOrThrow());
                    }
                }
            })
            .onError([this](const ldap::Error &error, ldap::ReadResultPtr) -> void { report(error); })
            .onFinal([this]() -> void { _session->close(); });
        request->send();
    }

    void report(const ldap::Error &error) {
        (void)el::io::printErrorLine(error.title());
        (void)el::io::printErrorLine(error.message());
        _exitCode = el::ExitCode::failure();
    }

    ldap::SessionPtr _session;
    el::ExitCode _exitCode = el::ExitCode::success();
};

auto main(const int argc, char *argv[]) -> int {
    auto app = DirectoryReader{argc, argv};
    return app.run();
}

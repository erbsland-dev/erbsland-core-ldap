// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0

#include <erbsland/conf/ConfError.hpp>
#include <erbsland/conf/Document.hpp>
#include <erbsland/conf/Parser.hpp>
#include <erbsland/ldap/ConnectionOptionsParser.hpp>
#include <erbsland/ldap/GetOptions.hpp>
#include <erbsland/ldap/SearchOptions.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParameterFailure.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/unittest/UnitTest.hpp>

using namespace el::text::literals;

TESTED_TARGETS(ConnectionOptions ConnectionOptionsParser GetOptions SearchOptions)
class OptionsTest final : public el::UnitTest {
public:
    void testConnectionDefaults() {
        auto options = el::ldap::ConnectionOptions{};
        REQUIRE_EQUAL(options.endpoint().toString(), "localhost:636"_el);
        REQUIRE_EQUAL(options.tlsProfile(), "tls"_el);
        options.setTransport(el::ldap::Transport::Tcp);
        REQUIRE_EQUAL(options.endpoint().toString(), "localhost:389"_el);
        auto explicitPort = el::ldap::ConnectionOptions{el::HostEndpoint::fromStringOrThrow("[::1]:9000"_el)};
        explicitPort.setTransport(el::ldap::Transport::Tcp);
        REQUIRE_EQUAL(explicitPort.endpoint().toString(), "[::1]:9000"_el);
        REQUIRE_THROWS_AS(el::ParameterFailure, el::ldap::ConnectionOptions{el::IpAddress{}});
    }

    void testConnectionValidationPreservesOptions() {
        auto options = el::ldap::ConnectionOptions{};
        options.setSimpleBind("reader@example.test"_el, "fixture-only"_el);
        REQUIRE_THROWS_AS(el::ParameterFailure, options.setSimpleBind("other"_el, ""_el));
        REQUIRE_THROWS_AS(el::ParameterFailure, options.setTlsProfile(""_el));
        REQUIRE_EQUAL(options.username(), "reader@example.test"_el);
        REQUIRE_EQUAL(options.authentication(), el::ldap::Authentication::Simple);
        options.setAnonymous();
        REQUIRE_EQUAL(options.authentication(), el::ldap::Authentication::None);
        REQUIRE(options.username().isEmpty());
    }

    void testConfiguration() {
        const auto options = parse(
            "[LDAP]\nEndPoint: \"[::1]:390\"\nTransport: \"tcp\"\nTLS Profile: \"tls/ldap\"\n"
            "Authentication: \"simple\"\nUserName: \"reader\"\nPassword: \"fixture-only\"\n"_el);
        REQUIRE_EQUAL(options.endpoint().toString(), "[::1]:390"_el);
        REQUIRE_EQUAL(options.tlsProfile(), "tls/ldap"_el);
        REQUIRE_EQUAL(options.authentication(), el::ldap::Authentication::Simple);
        for (
            const auto &body : el::StringList{
                "Transport: \"tcp\"\n"_el,
                "Endpoint: \"localhost:0\"\n"_el,
                "Endpoint: \"localhost:389\"\nTransport: \"TCP\"\n"_el,
                "Endpoint: 7\n"_el,
                "Endpoint: \"localhost:389\"\nUnexpected: \"x\"\n"_el,
                "Endpoint: \"localhost:389\"\nPassword: \"fixture-only\"\n"_el,
                "Endpoint: \"localhost:389\"\nAuthentication: \"simple\"\nUsername: \"reader\"\n"_el}) {
            REQUIRE_THROWS_AS(el::conf::ConfError, parse(el::String::fromJoined({"[LDAP]\n"_el, body})));
        }
    }

    void testReadLimitsAndSelectors() {
        auto options = el::ldap::SearchOptions{el::ldap::Path{}};
        REQUIRE_EQUAL(options.scope(), el::ldap::SearchScope::Subtree);
        REQUIRE_EQUAL(options.filter().toString(), "(objectClass=*)"_el);
        options.setSizeLimit(el::ItemCount::infinite()).setTimeLimit(el::Seconds{2147483647});
        REQUIRE_THROWS_AS(el::ParameterFailure, options.setSizeLimit(el::ItemCount{2147483648U}));
        REQUIRE_THROWS_AS(el::ParameterFailure, options.setTimeLimit(el::Seconds{-1}));
        options.setAttributes(el::StringList{"1.1"_el, "name;lang-en"_el, "*"_el});
        REQUIRE_THROWS_AS(el::ParseError, options.setAttributes(el::StringList{"name;"_el}));
        REQUIRE_EQUAL(options.attributes().count(), el::ItemCount{3U});
        REQUIRE_EQUAL(options.timeLimit(), el::Seconds{2147483647});
        REQUIRE(options.sizeLimit().isInfinite());
    }

private:
    auto parse(const el::String &source) -> el::ldap::ConnectionOptions {
        const auto document = el::conf::Parser{}.parseTextOrThrow(source);
        return el::ldap::ConnectionOptionsParser{document->value("LDAP"_el)}.parse();
    }
};

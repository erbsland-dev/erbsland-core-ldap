// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "ConnectionOptionsParser.hpp"

#include <erbsland/conf/ConfError.hpp>
#include <erbsland/conf/ValueIterator.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParameterFailure.hpp>

namespace erbsland::ldap {

using namespace text::literals;

ConnectionOptionsParser::ConnectionOptionsParser(conf::ConstValuePtr section) : _section{std::move(section)} {
    if (!_section) {
        throw err::ParameterFailure{"Expected an LDAP configuration section."_el, "section"_el};
    }
}

auto ConnectionOptionsParser::parse() const -> ConnectionOptions {
    const auto invalid = [](const conf::Value &field, text::String message) -> void {
        throw conf::ConfError{
            conf::ConfErrorCategory::Validation, std::move(message), field.namePath(), field.location()};
    };
    if (!_section->isSectionWithNames()) {
        invalid(*_section, "Expected a named LDAP configuration section."_el);
    }
    const auto readText = [&invalid](const conf::ValuePtr &field) -> text::String {
        if (!field->isText()) {
            invalid(*field, "Expected LDAP configuration text."_el);
        }
        return field->asText();
    };
    const auto endpoint = _section->value("endpoint"_el);
    const auto transport = _section->value("transport"_el);
    const auto tlsProfile = _section->value("tls_profile"_el);
    const auto authentication = _section->value("authentication"_el);
    const auto username = _section->value("username"_el);
    const auto password = _section->value("password"_el);
    for (const auto &field : *_section) {
        if (field != endpoint && field != transport && field != tlsProfile && field != authentication &&
            field != username && field != password) {
            invalid(*field, "Unknown LDAP connection setting."_el);
        }
    }
    if (!endpoint) {
        invalid(*_section, "The LDAP endpoint setting is required."_el);
    }
    const auto parsed = network::HostEndpoint::fromString(readText(endpoint));
    if (!parsed) {
        invalid(*endpoint, "Expected an LDAP host and explicit port."_el);
    }
    auto result = ConnectionOptions{};
    try {
        result = ConnectionOptions{*parsed};
    } catch (const err::ParameterFailure &) {
        invalid(*endpoint, "Expected a usable LDAP destination and a nonzero port."_el);
    }
    if (transport) {
        const auto choice = readText(transport);
        if (choice == "tcp"_el) {
            result.setTransport(Transport::Tcp);
        } else if (choice != "tls"_el) {
            invalid(*transport, "Expected tls or tcp."_el);
        }
    }
    if (tlsProfile) {
        const auto label = readText(tlsProfile);
        if (label.isEmpty()) {
            invalid(*tlsProfile, "Expected a nonempty LDAP TLS profile label."_el);
        }
        result.setTlsProfile(label);
    }
    auto simple = false;
    if (authentication) {
        const auto choice = readText(authentication);
        if (choice == "simple"_el) {
            simple = true;
        } else if (choice != "none"_el) {
            invalid(*authentication, "Expected none or simple."_el);
        }
    }
    if (simple) {
        if (!username || !password) {
            invalid(*_section, "Simple bind requires username and password settings."_el);
        }
        auto identity = readText(username);
        if (identity.isEmpty() || !identity.isEncodingValid()) {
            invalid(*username, "Expected a nonempty UTF-8 LDAP bind identity."_el);
        }
        auto secret = readText(password);
        if (secret.isEmpty()) {
            invalid(*password, "Expected a nonempty LDAP bind password."_el);
        }
        result.setSimpleBind(std::move(identity), std::move(secret));
    } else if (username || password) {
        invalid(username ? *username : *password, "Credentials require simple authentication."_el);
    }
    return result;
}

}

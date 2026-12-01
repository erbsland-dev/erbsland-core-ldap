// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "ConnectionOptions.hpp"

#include <erbsland/Literals.hpp>
#include <erbsland/ParameterFailure.hpp>

namespace erbsland::ldap {

using err::ParameterFailure;
using namespace text::literals;

ConnectionOptions::ConnectionOptions() : ConnectionOptions{network::HostName::fromStringOrThrow("localhost"_el)} {
}

ConnectionOptions::ConnectionOptions(network::HostEndpoint endpoint) : _endpoint{std::move(endpoint)} {
    const auto address = _endpoint.host().address();
    if (_endpoint.port().isAutomatic() || (address && address->isAny()) ||
        (_endpoint.scopeId().isSpecified() && (!address || !address->isV6()))) {
        throw ParameterFailure{"Expected a usable LDAP destination and a nonzero port."_el, "endpoint"_el};
    }
}

ConnectionOptions::ConnectionOptions(network::HostName hostName) : _endpoint{std::move(hostName), {}} {
}

ConnectionOptions::ConnectionOptions(network::IpAddress ipAddress) : _endpoint{ipAddress, {}} {
    if (ipAddress.isAny()) {
        throw ParameterFailure{"Expected a usable LDAP destination address."_el, "ipAddress"_el};
    }
}

auto ConnectionOptions::endpoint() const -> network::HostEndpoint {
    if (!_endpoint.port().isAutomatic()) {
        return _endpoint;
    }
    if (_transport == Transport::Tls) {
        return {_endpoint.host(), network::Port{636}};
    }
    return {_endpoint.host(), network::Port{389}};
}

auto ConnectionOptions::setTransport(Transport transport) -> ConnectionOptions & {
    if (transport != Transport::Tcp && transport != Transport::Tls) {
        throw ParameterFailure{"Invalid LDAP transport."_el, "transport"_el};
    }
    _transport = transport;
    return *this;
}

auto ConnectionOptions::setTlsProfile(text::String label) -> ConnectionOptions & {
    if (label.isEmpty()) {
        throw ParameterFailure{"Expected a nonempty LDAP TLS profile label."_el, "label"_el};
    }
    _tlsProfile = std::move(label);
    return *this;
}

auto ConnectionOptions::setSimpleBind(text::String username, text::String password) -> ConnectionOptions & {
    if (username.isEmpty() || !username.isEncodingValid()) {
        throw ParameterFailure{"Expected a nonempty UTF-8 bind identity."_el, "username"_el};
    }
    if (password.isEmpty()) {
        throw ParameterFailure{"Expected a nonempty bind password."_el, "password"_el};
    }
    password.markAsSensitive();
    _username = std::move(username);
    _password = std::move(password);
    _authentication = Authentication::Simple;
    return *this;
}

auto ConnectionOptions::setAnonymous() -> ConnectionOptions & {
    _username = {};
    _password = {};
    _authentication = Authentication::None;
    return *this;
}

}

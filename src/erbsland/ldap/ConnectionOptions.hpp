// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Authentication.hpp"
#include "Transport.hpp"

#include <erbsland/HostEndpoint.hpp>
#include <erbsland/HostName.hpp>
#include <erbsland/IpAddress.hpp>
#include <erbsland/String.hpp>

namespace erbsland::ldap {

/// Configure the endpoint, transport, and LDAP authentication.
/// @tested{OptionsTest}
class ConnectionOptions final {
    friend class Session;

public:
    /// Create options targeting localhost.
    ConnectionOptions();
    /// Create options with an explicit remote port.
    /// @param endpoint The destination with a nonzero port.
    explicit ConnectionOptions(network::HostEndpoint endpoint);
    /// Create options with a transport-dependent port.
    /// @param hostName The destination host name.
    explicit ConnectionOptions(network::HostName hostName);
    /// Create options with a transport-dependent port.
    /// @param ipAddress The destination address.
    explicit ConnectionOptions(network::IpAddress ipAddress);

public: // accessors
    /// Get the effective destination.
    [[nodiscard]] auto endpoint() const -> network::HostEndpoint;
    /// Get the selected transport.
    [[nodiscard]] auto transport() const -> Transport { return _transport; }
    /// Select a transport.
    auto setTransport(Transport transport) -> ConnectionOptions &;
    /// Get the Core TLS profile label.
    [[nodiscard]] auto tlsProfile() const -> text::String { return _tlsProfile; }
    /// Set a nonempty Core TLS client profile label.
    auto setTlsProfile(text::String label) -> ConnectionOptions &;
    /// Get the authentication mechanism.
    [[nodiscard]] auto authentication() const -> Authentication { return _authentication; }
    /// Get the simple-bind identity.
    [[nodiscard]] auto username() const -> text::String { return _username; }

public: // authentication
    /// Select LDAPv3 simple bind.
    /// @param username The nonempty identity, exactly as sent to the server.
    /// @param password The nonempty secret, retained in sensitive storage.
    auto setSimpleBind(text::String username, text::String password) -> ConnectionOptions &;
    /// Select the initial anonymous LDAP state and clear credentials.
    auto setAnonymous() -> ConnectionOptions &;

private:
    network::HostEndpoint _endpoint;                      ///< Explicit endpoint or host with an automatic port.
    Transport _transport{Transport::Tls};                 ///< Selected transport.
    text::String _tlsProfile{"tls"};                      ///< Selected TLS profile.
    Authentication _authentication{Authentication::None}; ///< Selected authentication mechanism.
    text::String _username;                               ///< Exact bind identity.
    text::String _password;                               ///< Sensitive bind secret.
};

}

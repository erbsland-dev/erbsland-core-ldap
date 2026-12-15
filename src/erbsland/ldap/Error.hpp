// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "ErrorKind.hpp"

#include <erbsland/NetworkErrorContext.hpp>
#include <erbsland/String.hpp>
#include <erbsland/StringList.hpp>

#include <cstdint>
#include <optional>

namespace erbsland::ldap {

/// Describe an asynchronous LDAP session or read failure.
/// @tested{SessionTest}
class Error final {
    friend class Session;

public: // accessors
    /// Get the failure category.
    [[nodiscard]] auto kind() const -> ErrorKind { return _kind; }
    /// Get a short summary of what failed.
    [[nodiscard]] auto title() const -> text::String { return _title; }
    /// Get the reason for the failure, including the server diagnostic when available.
    [[nodiscard]] auto message() const -> text::String { return _message; }
    /// Get the numeric result code for an LDAP error.
    [[nodiscard]] auto resultCode() const -> std::optional<std::int32_t> { return _resultCode; }
    /// Get the matched DN, if supplied.
    [[nodiscard]] auto matchedDn() const -> text::String { return _matchedDn; }
    /// Get the referral alternatives, if supplied.
    [[nodiscard]] auto referralUrls() const -> text::StringList { return _referralUrls; }
    /// Get the available details of a network failure.
    [[nodiscard]] auto networkContext() const -> std::optional<network::NetworkErrorContext> { return _networkContext; }

private:
    /// Construct a failure with a diagnostic.
    /// @param kind The category of failure.
    /// @param title A summary of what failed.
    /// @param message The reason supplied to event handlers.
    Error(ErrorKind kind, text::String title, text::String message);

private:
    ErrorKind _kind;                                             ///< Failure category.
    text::String _title;                                         ///< Summary of what failed.
    text::String _message;                                       ///< Diagnostic message.
    std::optional<std::int32_t> _resultCode;                     ///< LDAP result code.
    text::String _matchedDn;                                     ///< Matched directory DN.
    text::StringList _referralUrls;                              ///< LDAP referral alternatives.
    std::optional<network::NetworkErrorContext> _networkContext; ///< Original Core context.
};

}

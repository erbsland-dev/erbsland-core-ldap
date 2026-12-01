// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "LdifWriter.hpp"

#include <erbsland/Application.hpp>
#include <erbsland/ldap/ConnectionOptions.hpp>
#include <erbsland/ldap/Error.hpp>
#include <erbsland/ldap/GetOptions.hpp>
#include <erbsland/ldap/ReadResultPtr.hpp>
#include <erbsland/ldap/SearchOptions.hpp>
#include <erbsland/ldap/SessionPtr.hpp>

#include <optional>
#include <variant>
#include <vector>

namespace erbsland::ldap::query {

/// Run one or more LDAP reads on a shared connection.
class QueryApplication final : public core::Application {
    /// Hold a query and the outcome associated with its command-line position.
    struct Read {
        std::variant<GetOptions, SearchOptions> options; ///< Prepared options for the requested read.
        ReadResultPtr result;                            ///< Full or partial result.
        std::optional<Error> error;                      ///< Error if this read failed.
    };

public:
    using Application::Application;

protected: // implement Application
    void registerCommandLineOptions(const options::OptionsPtr &options) override;
    void handleCommandLineOptions(const options::OptionValuesPtr &values) override;
    auto main() -> unit::ExitCode override;

private:
    /// Validate connection arguments and load any LDAP and TLS settings.
    /// @param values The parsed command-line options.
    void readConnectionOptions(const options::OptionValuesPtr &values);
    /// Read credentials from the selected command-line source.
    /// @param values The parsed command-line options.
    /// @return The sensitive bind password.
    [[nodiscard]] auto readBindPassword(const options::OptionValuesPtr &values) -> text::String;
    /// Validate the command and collect reads in argument order.
    /// @param values The parsed command-line options.
    void readQueries(const options::OptionValuesPtr &values);
    /// Open the LDAP session on the application event loop.
    void start();
    /// Submit all configured reads on the ready session.
    void submitReads();
    /// Write a session or read error to standard error.
    /// @param context The affected session or entry.
    /// @param error The LDAP failure details.
    void reportError(const text::String &context, const Error &error) const;
    /// Write the collected results and exit with their aggregate status.
    void finish();

private:
    ConnectionOptions _connection;     ///< Parsed connection settings.
    std::vector<Read> _reads;          ///< Reads in argument order.
    std::optional<LdifWriter> _output; ///< Query result renderer.
    SessionPtr _session;               ///< Current LDAP session.
    std::size_t _inFlight = 0;         ///< Requests awaiting their final event.
    bool _failed = false;              ///< An LDAP operation or session failed.
};

}
